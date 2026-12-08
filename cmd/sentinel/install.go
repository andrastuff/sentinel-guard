package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	sentinelguard "github.com/andrastuff/sentinel-guard"
	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/config"
	"github.com/andrastuff/sentinel-guard/internal/setup"
	"github.com/andrastuff/sentinel-guard/internal/spool"
	"github.com/andrastuff/sentinel-guard/packaging"
)

func requireRoot(cmd string, stderr io.Writer) bool {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		fmt.Fprintf(stderr, "%s: jalankan sebagai root di Linux (sudo sentinel %s)\n", cmd, cmd)
		return false
	}
	return true
}

func systemctl(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}

func serviceActive() bool { return systemctl("is-active", "--quiet", setup.Service) == nil }

// cmdInstall memasang (atau meng-upgrade) Sentinel dari binary ini: program,
// service systemd, konfigurasi (dibuat bila belum ada), dan PANDUAN.md.
func cmdInstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", config.DefaultPath, "lokasi sentinel.conf")
	auditRules := fs.Bool("audit-rules", false, "pasang aturan auditd generik bila host belum punya")
	crowdsec := fs.Bool("crowdsec", true, "buat key bouncer baca-saja bila CrowdSec terpasang (hanya saat konfigurasi baru)")
	noStart := fs.Bool("no-start", false, "pasang tanpa menyalakan service")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !requireRoot("install", stderr) {
		return 1
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "install:", err); return 1 }

	wasActive := serviceActive()
	serviceHandled := false
	if wasActive {
		// Hentikan daemon sebelum memperbarui binary/panduan agar tidak memindai
		// file yang sedang ditulis dan memicu alert self-monitoring palsu.
		_ = systemctl("stop", setup.Service)
		defer func() {
			if !*noStart && !serviceHandled {
				_ = systemctl("start", setup.Service)
			}
		}()
	}

	// Hash file milik Sentinel sebelum install menulis apa pun: baseline hanya
	// disesuaikan untuk perubahan yang dibuat install sendiri.
	managed := managedFiles(*path)
	before := collector.FileHashes(managed)

	// 1. Program
	if err := installBinary(); err != nil {
		return fail(err)
	}
	_ = os.Remove(setup.LinkPath)
	if err := os.Symlink(setup.BinPath, setup.LinkPath); err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "Program     :", setup.BinPath, "(perintah: sentinel)")

	// 2. Konfigurasi
	if err := os.MkdirAll(filepath.Dir(*path), 0700); err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(setup.StateDir, 0700); err != nil {
		return fail(err)
	}
	if *path == config.DefaultPath {
		if _, err := os.Stat(*path); os.IsNotExist(err) {
			if _, err := os.Stat(config.LegacyPath); err == nil {
				if err := os.Rename(config.LegacyPath, *path); err != nil {
					return fail(err)
				}
				fmt.Fprintln(stdout, "Konfigurasi : sentinel.env diganti nama menjadi", *path)
			}
		}
	}
	fresh := false
	if _, err := os.Stat(*path); os.IsNotExist(err) {
		fresh = true
		if err := initConfig(*path, *crowdsec, *auditRules, stdout); err != nil {
			return fail(err)
		}
	} else {
		fmt.Fprintln(stdout, "Konfigurasi :", *path, "(sudah ada, nilai dipertahankan)")
		if *auditRules {
			cfg, err := loadConfig(*path)
			if err != nil {
				return fail(err)
			}
			installAuditRules(cfg, stdout)
		}
	}
	cfg, err := loadConfig(*path)
	if err != nil {
		return fail(fmt.Errorf("%w\nPerbaiki %s lalu jalankan ulang: sentinel install", err, *path))
	}
	if !fresh {
		if changed, err := refreshEnv(*path, cfg); err != nil {
			fmt.Fprintln(stdout, "Konfigurasi : format tidak diperbarui:", err)
		} else if changed {
			fmt.Fprintln(stdout, "Konfigurasi : penjelasan diperbarui ke versi ini; semua nilai tetap (salinan lama: .bak)")
		}
	}
	if msg, err := writeRules(*path, cfg); err != nil {
		fmt.Fprintln(stdout, "Aturan      : tidak diperbarui:", err)
	} else {
		fmt.Fprintln(stdout, "Aturan      :", msg)
	}
	if cfg, err = loadConfig(*path); err != nil {
		return fail(err)
	}

	// 3. Panduan khusus host (manusia dan AI agent)
	guide := setup.GuidePath(*path)
	if err := setup.WriteFileAtomic(guide, []byte(setup.RenderGuide(cfg, version, time.Now(), sentinelguard.Readme)), 0600, false); err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "Panduan     :", guide)
	agentGuide := setup.AgentGuidePath(*path)
	if err := setup.WriteFileAtomic(agentGuide, []byte(setup.RenderAgentGuide(cfg, version, time.Now(), sentinelguard.AgentGuide)), 0600, false); err != nil {
		return fail(err)
	}
	fmt.Fprintln(stdout, "Panduan AI  :", agentGuide)

	// 4. Service & sinkronisasi baseline file terkelola
	if err := writeIfChanged(setup.UnitPath, packaging.SystemdUnit, 0644); err != nil {
		return fail(err)
	}
	_ = syncManagedPersistenceBaseline(cfg, managed, before)
	if err := systemctl("daemon-reload"); err != nil {
		return fail(err)
	}
	if err := systemctl("enable", setup.Service); err != nil {
		return fail(err)
	}
	state := "terpasang, belum dinyalakan (-no-start)"
	if !*noStart {
		serviceHandled = true
		if err := systemctl("restart", setup.Service); err != nil {
			return fail(err)
		}
		time.Sleep(2 * time.Second)
		state = "AKTIF"
		if !serviceActive() {
			state = "GAGAL start: journalctl -u " + setup.Service + " -n 30"
		}
	}
	fmt.Fprintf(stdout, "Service     : %s %s\n", setup.Service, state)

	channels := "BELUM ADA, temuan hanya tersimpan di server"
	if len(cfg.Notify.Channels) > 0 {
		channels = strings.Join(cfg.Notify.Channels, ", ")
	}
	fmt.Fprintf(stdout, "Saluran     : %s\nSumber      : %s\n", channels, strings.Join(cfg.Sources, ", "))
	for _, w := range cfg.Warnings {
		fmt.Fprintln(stdout, "PERINGATAN  :", w)
	}
	if fresh || len(cfg.Notify.Channels) == 0 {
		fmt.Fprint(stdout, `
Langkah berikutnya:
  sentinel set SMTP_HOST=smtp.gmail.com SMTP_USERNAME=<akun> SMTP_TO=<penerima>
  sentinel set SMTP_PASSWORD          (app password, diminta tanpa ditampilkan)
  sentinel keys                       (key SSH yang ada sudah dipercaya; hapus yang salah: sentinel keys remove <fp>)
  sentinel test-notify
`)
	}
	fmt.Fprintf(stdout, "\nSemua perintah dan lokasi: cat %s\n", guide)
	if strings.HasPrefix(state, "GAGAL") {
		return 1
	}
	return 0
}

func installBinary() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(self); err == nil {
		self = real
	}
	if self == setup.BinPath {
		return nil
	}
	data, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(setup.InstallDir, 0755); err != nil {
		return err
	}
	tmp := setup.BinPath + ".new"
	if err := os.WriteFile(tmp, data, 0755); err != nil {
		return err
	}
	return os.Rename(tmp, setup.BinPath)
}

func writeIfChanged(path string, data []byte, perm os.FileMode) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	return setup.WriteFileAtomic(path, data, perm, false)
}

// cmdUninstall mencopot service dan program. -purge juga menghapus konfigurasi,
// data, aturan auditd milik Sentinel, dan bouncer CrowdSec.
func cmdUninstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", config.DefaultPath, "lokasi sentinel.conf")
	purge := fs.Bool("purge", false, "hapus juga konfigurasi, data, aturan auditd, dan bouncer CrowdSec")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !requireRoot("uninstall", stderr) {
		return 1
	}
	_ = systemctl("disable", "--now", setup.Service)
	for _, p := range []string{setup.UnitPath, setup.LinkPath} {
		_ = os.Remove(p)
	}
	_ = systemctl("daemon-reload")
	_ = os.RemoveAll(setup.InstallDir)
	fmt.Fprintln(stdout, "Service dan program dihapus.")
	if !*purge {
		fmt.Fprintf(stdout, "Konfigurasi %s dan data %s tetap ada (hapus dengan: sentinel uninstall -purge).\n", filepath.Dir(*path), setup.StateDir)
		return 0
	}
	_ = os.RemoveAll(filepath.Dir(*path))
	_ = os.RemoveAll(setup.StateDir)
	if _, err := os.Stat(setup.AuditRulesPath); err == nil {
		_ = os.Remove(setup.AuditRulesPath)
		_ = exec.Command("augenrules", "--load").Run()
		fmt.Fprintln(stdout, "Aturan auditd Sentinel dihapus.")
	}
	if _, err := exec.LookPath("cscli"); err == nil {
		if exec.Command("cscli", "bouncers", "delete", "sentinel-guard").Run() == nil {
			fmt.Fprintln(stdout, "Bouncer CrowdSec sentinel-guard dihapus.")
		}
	}
	fmt.Fprintln(stdout, "Konfigurasi dan data dihapus.")
	return 0
}

// cmdSet mengubah sentinel.conf: KEY=VALUE..., atau KEY saja untuk rahasia
// (nilai dibaca dari terminal tanpa ditampilkan). Nilai diperiksa sebelum
// disimpan; service di-restart bila sedang berjalan.
func cmdSet(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", config.DefaultPath, "file sentinel.conf")
	noRestart := fs.Bool("no-restart", false, "jangan restart service")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	*path = config.ResolvePath(*path)
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "set: pemakaian: sentinel set KEY=nilai [KEY2=nilai...]   atau   sentinel set SMTP_PASSWORD")
		return 2
	}
	old, err := os.ReadFile(*path)
	if err != nil {
		fmt.Fprintf(stderr, "set: %v (belum terpasang? jalankan: sentinel install)\n", err)
		return 1
	}
	content := string(old)
	var changed []string
	reader := bufio.NewReader(stdin)
	for _, arg := range fs.Args() {
		name, value, hasValue := strings.Cut(arg, "=")
		name = strings.TrimSpace(name)
		key, ok := config.KeyByName(name)
		if !ok {
			fmt.Fprintf(stderr, "set: variabel %s tidak dikenal (daftar lengkap ada di %s)\n", name, *path)
			return 2
		}
		if !hasValue {
			v, err := readSecret(reader, name, stdout)
			if err != nil {
				fmt.Fprintln(stderr, "set:", err)
				return 1
			}
			value = v
		}
		if content, err = setup.SetEnvValue(content, name, value); err != nil {
			fmt.Fprintf(stderr, "set: %s: %v\n", name, err)
			return 2
		}
		if key.Secret {
			changed = append(changed, name+" (rahasia, tidak ditampilkan)")
		} else {
			changed = append(changed, name+"="+value)
		}
	}
	if err := setup.WriteFileAtomic(*path, []byte(content), 0600, true); err != nil {
		fmt.Fprintln(stderr, "set:", err)
		return 1
	}
	if _, err := loadConfig(*path); err != nil {
		_ = setup.WriteFileAtomic(*path, old, 0600, false)
		fmt.Fprintf(stderr, "set: nilai ditolak, file dikembalikan seperti semula: %v\n", err)
		return 1
	}
	for _, c := range changed {
		fmt.Fprintln(stdout, "disimpan:", c)
	}
	if !*noRestart && runtime.GOOS == "linux" && serviceActive() {
		if err := systemctl("restart", setup.Service); err != nil {
			fmt.Fprintln(stderr, "set:", err)
			return 1
		}
		fmt.Fprintln(stdout, "service di-restart")
	} else {
		fmt.Fprintln(stdout, "berlaku setelah: systemctl restart", setup.Service)
	}
	return 0
}

// readSecret membaca satu baris dari terminal dengan echo dimatikan (stty).
func readSecret(r *bufio.Reader, name string, stdout io.Writer) (string, error) {
	fmt.Fprintf(stdout, "Nilai %s (tidak ditampilkan), lalu Enter: ", name)
	hidden := exec.Command("stty", "-echo")
	hidden.Stdin = os.Stdin
	if hidden.Run() == nil {
		defer func() {
			restore := exec.Command("stty", "echo")
			restore.Stdin = os.Stdin
			_ = restore.Run()
			fmt.Fprintln(stdout)
		}()
	}
	line, err := r.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", errors.New("tidak ada nilai yang dimasukkan")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// refreshEnv menulis ulang sentinel.conf dengan penjelasan dan variabel versi ini,
// mempertahankan semua nilai yang ada. Bila hasilnya tidak valid, file lama dikembalikan.
func refreshEnv(path string, cfg config.Config) (bool, error) {
	old, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	values, err := config.LoadEnv(path)
	if err != nil {
		return false, err
	}
	content := setup.RenderEnv(cfg, values)
	if content == string(old) {
		return false, nil
	}
	if err := setup.WriteFileAtomic(path, []byte(content), 0600, true); err != nil {
		return false, err
	}
	if _, err := loadConfig(path); err != nil {
		_ = setup.WriteFileAtomic(path, old, 0600, false)
		return false, err
	}
	return true, nil
}

// writeRules membuat atau memperbarui rules.conf: penjelasan terbaru, pilihan
// pengguna dipertahankan, dan isi SENTINEL_RULES lama dipindahkan ke sini.
func writeRules(confPath string, cfg config.Config) (string, error) {
	path := filepath.Join(filepath.Dir(confPath), config.RulesName)
	keep := map[string]config.RuleSetting{}
	old, err := os.ReadFile(path)
	exists := err == nil
	if exists {
		if keep, err = config.ParseRules(path); err != nil {
			return "", err
		}
	}
	moved := 0
	if legacy := strings.TrimSpace(cfg.Env["SENTINEL_RULES"]); legacy != "" {
		for _, item := range strings.Split(legacy, ",") {
			rule, sev, ok := strings.Cut(strings.TrimSpace(item), "=")
			if !ok {
				continue
			}
			s := keep[rule]
			if info, ok := config.CatalogRule(rule); ok && s.Severity == "" {
				s = config.RuleSetting{Severity: info.Severity, Realtime: info.Realtime}
			}
			if sev = strings.ToLower(strings.TrimSpace(sev)); sev == "off" {
				s.Off = true
			} else {
				s.Severity, s.Off = sev, false
			}
			keep[rule] = s
			moved++
		}
	}
	content := config.RenderRules(keep)
	if exists && content == string(old) && moved == 0 {
		return path + " (tidak berubah)", nil
	}
	if err := setup.WriteFileAtomic(path, []byte(content), 0600, exists); err != nil {
		return "", err
	}
	if moved > 0 {
		data, err := os.ReadFile(confPath)
		if err != nil {
			return "", err
		}
		updated, err := setup.SetEnvValue(string(data), "SENTINEL_RULES", "")
		if err != nil {
			return "", err
		}
		if err := setup.WriteFileAtomic(confPath, []byte(updated), 0600, true); err != nil {
			return "", err
		}
	}
	if _, err := loadConfig(confPath); err != nil {
		if exists {
			_ = setup.WriteFileAtomic(path, old, 0600, false)
		}
		return "", err
	}
	switch {
	case !exists:
		return path + " dibuat (edit untuk mematikan/mengubah aturan)", nil
	case moved > 0:
		return fmt.Sprintf("%s diperbarui; %d pengaturan SENTINEL_RULES dipindahkan ke sini", path, moved), nil
	}
	return path + " diperbarui ke versi ini (pilihan Anda tetap)", nil
}

// syncManagedPersistenceBaseline memperbarui baseline SHA-256 pada spool.db hanya
// untuk file milik Sentinel sendiri yang dikelola oleh `sentinel install`,
// sehingga upgrade binary/panduan tidak memicu alert CRITICAL palsu.
func syncManagedPersistenceBaseline(cfg config.Config, managed []string, before map[string]string) error {
	dbPath := filepath.Join(cfg.StateDir, "spool.db")
	if _, err := os.Stat(dbPath); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	q, err := spool.Open(ctx, dbPath, cfg.Spool.MaxBytes, cfg.Spool.MaxAge)
	if err != nil {
		return err
	}
	defer q.Close()
	const cursorSource = "collector.persistence"
	raw, err := q.Cursor(ctx, cursorSource)
	if err != nil || raw == "" {
		return err
	}
	updated, ok := collector.RefreshPersistenceBaseline(raw, managed, before)
	if !ok {
		return nil
	}
	return q.SetCursor(ctx, cursorSource, updated)
}

// managedFiles adalah file yang ditulis sentinel install sendiri.
func managedFiles(confPath string) []string {
	rulesPath := filepath.Join(filepath.Dir(confPath), config.RulesName)
	return []string{
		setup.BinPath,
		setup.UnitPath,
		confPath,
		confPath + ".bak",
		rulesPath,
		rulesPath + ".bak",
		setup.GuidePath(confPath),
		setup.AgentGuidePath(confPath),
		config.LegacyPath,
	}
}
