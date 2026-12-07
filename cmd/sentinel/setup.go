package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/config"
	"github.com/andrastuff/sentinel-guard/internal/setup"
)

func noLookup(string) (string, bool) { return "", false }

// cmdInit mendeteksi host lalu menulis sentinel.conf dan known_keys.txt.
func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", config.DefaultPath, "lokasi sentinel.conf")
	force := fs.Bool("force", false, "timpa sentinel.conf yang ada (salinan lama: .bak)")
	crowdsec := fs.Bool("crowdsec", true, "buat key bouncer baca-saja bila CrowdSec terpasang")
	auditRules := fs.Bool("audit-rules", false, "pasang aturan auditd generik ("+setup.AuditRulesPath+")")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if _, err := os.Stat(*path); err == nil && !*force {
		fmt.Fprintf(stderr, "init: %s sudah ada. Ubah langsung, atau jalankan ulang dengan -force (salinan lama disimpan sebagai .bak)\n", *path)
		return 1
	}
	if err := initConfig(*path, *crowdsec, *auditRules, stdout); err != nil {
		fmt.Fprintln(stderr, "init:", err)
		return 1
	}
	fmt.Fprint(stdout, `
Langkah berikutnya:
  1. Isi saluran email:  sentinel set SMTP_HOST=smtp.gmail.com SMTP_USERNAME=... SMTP_TO=...
                         sentinel set SMTP_PASSWORD        (diminta tanpa ditampilkan)
     atau Telegram:      sentinel set TELEGRAM_BOT_TOKEN   lalu   sentinel set TELEGRAM_CHAT_ID=...
  2. Cek key SSH tim:     sentinel keys   (hapus yang salah: sentinel keys remove <fingerprint>)
  3. Pasang service:      sentinel install
`)
	return 0
}

// initConfig mendeteksi host lalu menulis sentinel.conf dan known_keys.txt.
func initConfig(path string, crowdsec, auditRules bool, stdout io.Writer) error {
	detected, err := config.LoadWith("", config.RealHost(), noLookup)
	if err != nil {
		return err
	}
	values := map[string]string{"SENTINEL_HOST_LABEL": detected.HostLabel}
	fmt.Fprintf(stdout, "Terdeteksi: profil %s; sumber %s; user web %s\n",
		strings.Join(detected.Profiles, ","), strings.Join(detected.Sources, ","), orNone(detected.Collectors.Process.WatchUsers))

	if crowdsec {
		if _, err := exec.LookPath("cscli"); err == nil {
			name, key, err := setup.CreateCrowdSecBouncer(context.Background(), detected.HostLabel)
			if err != nil {
				fmt.Fprintln(stdout, "CrowdSec    : key bouncer GAGAL dibuat:", err)
			} else {
				values["CROWDSEC_API_KEY"] = key
				fmt.Fprintf(stdout, "CrowdSec    : bouncer baca-saja %q dibuat, key ditulis ke sentinel.conf\n", name)
			}
		} else {
			fmt.Fprintln(stdout, "CrowdSec    : tidak terpasang (lewati)")
		}
	}

	if err := setup.WriteFileAtomic(path, []byte(setup.RenderEnv(detected, values)), 0600, true); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Konfigurasi :", path)

	knownPath := filepath.Join(filepath.Dir(path), "known_keys.txt")
	keys := setup.ListHostKeys(setup.AuthorizedKeyFiles(), collector.KnownKeys{})
	if _, err := os.Stat(knownPath); os.IsNotExist(err) {
		if err := setup.WriteFileAtomic(knownPath, []byte(setup.RenderKnownKeys(keys, time.Now())), 0600, false); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Key SSH     : %d key di server otomatis dipercaya (%s). Cek daftar: sentinel keys\n", len(keys), knownPath)
	} else {
		fmt.Fprintln(stdout, "Key SSH     :", knownPath, "sudah ada (tidak diubah)")
	}

	if auditRules {
		installAuditRules(detected, stdout)
	}
	return nil
}

func installAuditRules(cfg config.Config, stdout io.Writer) {
	if _, err := exec.LookPath("augenrules"); err != nil {
		fmt.Fprintln(stdout, "auditd      : augenrules tidak ditemukan (pasang paket auditd dulu)")
		return
	}
	existing := setup.ExistingAuditKeys(filepath.Dir(setup.AuditRulesPath))
	for _, k := range []string{"ssh_keys", "identity", "tmp_exec"} {
		if file, ok := existing[k]; ok {
			fmt.Fprintf(stdout, "auditd      : aturan dengan key %q sudah ada di %s; tidak memasang aturan ganda. Sentinel tetap membaca key yang sama.\n", k, file)
			return
		}
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	rules := setup.RenderAuditRules(cfg, exists, lookupUID)
	if err := setup.WriteFileAtomic(setup.AuditRulesPath, []byte(rules), 0640, true); err != nil {
		fmt.Fprintln(stdout, "auditd      : GAGAL menulis aturan:", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "augenrules", "--load").CombinedOutput(); err != nil {
		fmt.Fprintf(stdout, "auditd      : aturan ditulis ke %s tetapi gagal dimuat: %s\n", setup.AuditRulesPath, config.Clip(strings.TrimSpace(string(out)), 300))
		return
	}
	fmt.Fprintln(stdout, "auditd      : aturan dipasang dan dimuat:", setup.AuditRulesPath)
}

func lookupUID(user string) (string, bool) {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) > 2 && f[0] == user {
			return f[2], true
		}
	}
	return "", false
}

func hostKeys(cfg config.Config) []setup.HostKey {
	known, _ := collector.LoadKnownKeys(cfg.Collectors.SSH.KnownKeysFile)
	return setup.ListHostKeys(setup.AuthorizedKeyFiles(), known)
}

// cmdKeys menampilkan key di authorized_keys host dan menyetujui yang sah.
func cmdKeys(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keys", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", config.DefaultPath, "file sentinel.conf")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := loadConfig(*path)
	if err != nil {
		fmt.Fprintln(stderr, "keys:", err)
		return 1
	}
	keys := hostKeys(cfg)
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintf(stdout, "Daftar key tim: %s\n\n%-9s %-52s %-14s %s\n", cfg.Collectors.SSH.KnownKeysFile, "STATUS", "FINGERPRINT", "AKUN", "KOMENTAR")
		for _, k := range keys {
			status := "BELUM"
			if k.Known {
				status = "dikenal"
			}
			fmt.Fprintf(stdout, "%-9s %-52s %-14s %s\n", status, k.Fingerprint, setup.KeyOwner(k.File), k.Comment)
		}
		fmt.Fprintln(stdout, "\nHapus key yang tidak dikenal: sentinel keys remove <fingerprint>\nTambah key baru yang sah:     sentinel keys add <fingerprint>|all")
		return 0
	}
	if len(rest) < 2 {
		fmt.Fprintln(stderr, "keys: pemakaian: sentinel keys add <fingerprint>...|all   atau   sentinel keys remove <fingerprint>...")
		return 2
	}
	switch rest[0] {
	case "add", "trust":
	case "remove", "rm", "untrust":
		for _, fp := range rest[1:] {
			ok, err := setup.RemoveKnownKey(cfg.Collectors.SSH.KnownKeysFile, fp)
			if err != nil {
				fmt.Fprintln(stderr, "keys:", err)
				return 1
			}
			if ok {
				fmt.Fprintln(stdout, "dihapus dari daftar:", fp, "(login dengan key ini sekarang memicu alert critical; hapus juga dari authorized_keys bila memang bukan milik tim)")
			} else {
				fmt.Fprintln(stdout, "tidak ada di daftar:", fp)
			}
		}
		return 0
	default:
		fmt.Fprintln(stderr, "keys: perintah tidak dikenal:", rest[0], "(pakai add atau remove)")
		return 2
	}
	want := map[string]bool{}
	for _, fp := range rest[1:] {
		want[fp] = true
	}
	added := 0
	for _, k := range keys {
		if k.Known || (!want["all"] && !want[k.Fingerprint]) {
			continue
		}
		if err := setup.AppendKnownKey(cfg.Collectors.SSH.KnownKeysFile, k); err != nil {
			fmt.Fprintln(stderr, "keys:", err)
			return 1
		}
		k.Known = true
		added++
		fmt.Fprintf(stdout, "disetujui: %s (akun %s)\n", k.Fingerprint, setup.KeyOwner(k.File))
	}
	if added == 0 {
		fmt.Fprintln(stdout, "tidak ada key baru yang cocok")
	}
	return 0
}

// checkCrowdSec memeriksa key bouncer tanpa menggeser stream keputusan.
func checkCrowdSec(c config.CrowdSec) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.LAPI, "/")+"/v1/decisions?ip=127.0.0.1", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Api-Key", c.APIKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("LAPI tidak bisa dihubungi di %s", c.LAPI)
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("key ditolak (HTTP %d): buat ulang dengan cscli bouncers add", resp.StatusCode)
	case resp.StatusCode >= 300:
		return fmt.Errorf("LAPI menjawab HTTP %d", resp.StatusCode)
	}
	return nil
}
