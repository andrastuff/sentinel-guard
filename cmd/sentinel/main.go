package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/agent"
	"github.com/andrastuff/sentinel-guard/internal/alert"
	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/config"
	"github.com/andrastuff/sentinel-guard/internal/event"
	"github.com/andrastuff/sentinel-guard/internal/setup"
)

const version = "0.2.0-dev"

const usage = `Sentinel Guard ` + version + ` — agen keamanan host Linux

Pemasangan:
  sentinel install     [-audit-rules] [-no-start]   pasang/upgrade: program, service, konfigurasi, PANDUAN.md
  sentinel uninstall   [-purge]                     copot (-purge: termasuk konfigurasi dan data)
  sentinel set         KEY=nilai... | KEY           ubah sentinel.conf (KEY saja = rahasia, diminta tanpa tampil)
  sentinel init        [-config path] [-force] [-crowdsec=false] [-audit-rules]
                       deteksi host, tulis sentinel.conf + known_keys.txt
  sentinel keys        [-config path]                 daftar key SSH di host (dikenal/BELUM)
  sentinel keys        [-config path] add <fingerprint>...|all    tambah key tim
  sentinel keys        [-config path] remove <fingerprint>...     hapus key dari daftar
  sentinel doctor      [-config path]                 periksa konfigurasi dan koneksi
  sentinel test-notify [-config path]                 kirim pesan uji ke semua saluran

Operasional:
  sentinel run         [-config path]                 jalankan agen (dipakai systemd)
  sentinel recent      [-config path] [-since 24h|2026-12-07] [-until ...] [-severity warn] [-rule ssh.] [-json]
                       ringkasan temuan terakhir dari spool.db (read-only)
  sentinel silence     [-config path] 30m [alasan]    mode senyap (mis. saat deploy): hanya critical dan realtime dikirim
  sentinel silence     [-config path] off|status
  sentinel scan-once   [-config path] [-from-start] [-only a,b] [-summary]
                       satu putaran sumber, cetak temuan (tanpa kirim/simpan)
  sentinel version

Bawaan -config: ` + config.DefaultPath

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "sentinel", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, usage)
		return 0
	case "init":
		return cmdInit(rest, stdout, stderr)
	case "keys":
		return cmdKeys(rest, stdout, stderr)
	case "install":
		return cmdInstall(rest, stdout, stderr)
	case "uninstall":
		return cmdUninstall(rest, stdout, stderr)
	case "set":
		return cmdSet(rest, os.Stdin, stdout, stderr)
	case "doctor", "check-config":
		return withConfig("doctor", rest, stdout, stderr, func(cfg config.Config, _ *flag.FlagSet) int { return doctor(cfg, stdout) })
	case "test-notify":
		return withConfig(cmd, rest, stdout, stderr, func(cfg config.Config, _ *flag.FlagSet) int { return testNotify(cfg, stdout, stderr) })
	case "silence":
		return withConfig(cmd, rest, stdout, stderr, func(cfg config.Config, fs *flag.FlagSet) int { return silence(cfg, fs.Args(), stdout, stderr) })
	case "scan-once":
		return cmdScanOnce(rest, stdout, stderr)
	case "recent":
		return cmdRecent(rest, stdout, stderr)
	case "run":
		return withConfig(cmd, rest, stdout, stderr, func(cfg config.Config, _ *flag.FlagSet) int {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			logger := slog.New(slog.NewJSONHandler(stderr, nil))
			for _, w := range cfg.Warnings {
				logger.Warn("configuration", "warning", w)
			}
			if err := agent.Run(ctx, cfg, version, logger); err != nil {
				logger.Error("agent stopped", "error", err)
				return 1
			}
			return 0
		})
	}
	fmt.Fprintln(stderr, usage)
	return 2
}

// withConfig mengurai -config lalu memuat konfigurasi.
func withConfig(name string, args []string, stdout, stderr io.Writer, fn func(config.Config, *flag.FlagSet) int) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", config.DefaultPath, "file sentinel.conf")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if name != "silence" && fs.NArg() != 0 {
		fmt.Fprintf(stderr, "%s: argumen tidak dikenal: %s\n", name, strings.Join(fs.Args(), " "))
		return 2
	}
	cfg, err := loadConfig(*path)
	if err != nil {
		fmt.Fprintln(stderr, name+":", err)
		return 1
	}
	return fn(cfg, fs)
}

func loadConfig(path string) (config.Config, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return config.Config{}, fmt.Errorf("%s belum ada: jalankan \"sentinel init\" dulu", path)
	}
	return config.Load(path)
}

func doctor(cfg config.Config, stdout io.Writer) int {
	code := 0
	collectors, err := agent.BuildCollectors(cfg)
	if err != nil {
		fmt.Fprintln(stdout, "GAGAL:", err)
		return 1
	}
	if _, err := agent.BuildSenders(cfg); err != nil {
		fmt.Fprintln(stdout, "GAGAL:", err)
		return 1
	}
	deadman, err := cfg.Env.DeadmanURL()
	if err != nil {
		fmt.Fprintln(stdout, "GAGAL:", err)
		return 1
	}
	var names []string
	for _, c := range collectors {
		names = append(names, fmt.Sprintf("%s(%s)", c.Name(), c.Every()))
	}
	row := func(k, v string) { fmt.Fprintf(stdout, "  %-13s: %s\n", k, v) }
	fmt.Fprintln(stdout, "Konfigurasi valid:", cfg.Path)
	row("host", fmt.Sprintf("%s  (zona waktu %s)", cfg.HostLabel, cfg.Location))
	row("mode", cfg.Mode+" ("+config.Modes[cfg.Mode].Summary+")")
	off, rt := 0, 0
	for _, s := range cfg.Rules.Severity {
		if s == "off" {
			off++
		}
	}
	for _, on := range cfg.Rules.Realtime {
		if on {
			rt++
		}
	}
	rulesFile := cfg.Rules.File
	if _, err := os.Stat(rulesFile); err != nil {
		rulesFile = "bawaan (" + config.RulesName + " belum ada; dibuat oleh sentinel install)"
	}
	row("aturan", fmt.Sprintf("%s: %d dimatikan, %d realtime selain critical", rulesFile, off, rt))
	row("profil", strings.Join(cfg.Profiles, ","))
	row("sumber", orNone(names))
	row("user web", orNone(cfg.Collectors.Process.WatchUsers))
	row("saluran", orNone(cfg.Notify.Channels))
	for _, sev := range []string{"critical", "warn", "info"} {
		r := cfg.Notify.Routes[sev]
		dest := append([]string{}, r.Channels...)
		if r.Digest || len(dest) == 0 {
			dest = append(dest, "ringkasan harian")
		}
		row("  "+sev, strings.Join(dest, ", "))
	}
	digest := "mati"
	if cfg.Notify.DigestHour >= 0 {
		digest = fmt.Sprintf("%02d:%02d", cfg.Notify.DigestHour, cfg.Notify.DigestMinute)
	}
	row("ringkasan", fmt.Sprintf("%s, gabung alert serupa %s, warn ditahan %s", digest, cfg.Notify.Cooldown, cfg.Notify.WarnDelay))
	if deadman == "" {
		row("dead-man", "MATI (disarankan: isi DEADMAN_URL agar ada yang memberi tahu bila agen dimatikan)")
	} else {
		row("dead-man", "aktif")
	}
	row("webhook", fmt.Sprint(cfg.Webhook.Enabled()))
	if len(cfg.Notify.Channels) == 0 {
		fmt.Fprintln(stdout, "  PERINGATAN   : belum ada saluran: isi TELEGRAM_* atau SMTP_*; temuan hanya tercatat lokal")
	}

	if cfg.Collectors.SSH.Enabled || cfg.Collectors.Persistence.Enabled {
		reportSSHKeyStatus(cfg, setup.SSHAuthorizedKeyPaths(""), setup.AuthorizedKeyFiles(), stdout)
	}
	if cfg.Collectors.SSH.Enabled && cfg.Collectors.SSH.AuthLog == "journald" {
		if _, err := exec.LookPath("journalctl"); err != nil {
			row("ssh", "GAGAL: journalctl tidak ditemukan")
			code = 1
		} else {
			row("ssh", "journald (systemd)")
		}
	}
	if cfg.Collectors.Audit.Enabled {
		if f, err := os.Open(cfg.Collectors.Audit.Log); err != nil {
			row("auditd", "GAGAL membaca "+cfg.Collectors.Audit.Log+": "+err.Error())
			code = 1
		} else {
			f.Close()
			row("auditd", "log terbaca")
		}
	}
	if cfg.Collectors.CrowdSec.Enabled {
		if err := checkCrowdSec(cfg.Collectors.CrowdSec); err != nil {
			row("crowdsec", "GAGAL: "+err.Error())
			code = 1
		} else {
			row("crowdsec", "terhubung ke "+cfg.Collectors.CrowdSec.LAPI)
		}
	}
	if s, ok := agent.SilenceReader(cfg.StateDir)(time.Now()); ok {
		row("mode senyap", fmt.Sprintf("AKTIF sampai %s (%s)", s.Until.In(cfg.Location).Format("15:04"), s.Reason))
	}
	for _, w := range cfg.Warnings {
		fmt.Fprintln(stdout, "  PERINGATAN   :", w)
	}
	return code
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "(tidak ada)"
	}
	return strings.Join(s, ", ")
}

func reportSSHKeyStatus(cfg config.Config, sshAuthFiles, allHostKeyFiles []string, stdout io.Writer) {
	known, _ := collector.LoadKnownKeys(cfg.Collectors.SSH.KnownKeysFile)
	unknown := 0
	for _, k := range setup.ListHostKeys(allHostKeyFiles, known) {
		if !k.Known {
			unknown++
		}
	}
	msg := fmt.Sprintf("%d terdaftar (%s)", len(known), cfg.Collectors.SSH.KnownKeysFile)
	if unknown > 0 {
		msg += fmt.Sprintf(", %d key di host BELUM terdaftar: periksa dengan \"sentinel keys\"", unknown)
	}
	if len(known) == 0 {
		msg += " — deteksi key asing NONAKTIF"
	}
	fmt.Fprintf(stdout, "  %-13s: %s\n", "key SSH tim", msg)

	stale := setup.StaleKnownKeys(sshAuthFiles, known)
	if len(stale) == 0 {
		return
	}
	var items []string
	for _, s := range stale {
		if s.Label != "" {
			items = append(items, fmt.Sprintf("%s (%s)", s.Fingerprint, s.Label))
		} else {
			items = append(items, s.Fingerprint)
		}
	}
	fmt.Fprintf(stdout, "  PERINGATAN   : %d key di %s tidak ada lagi di .ssh/authorized_keys atau .ssh/authorized_keys2 (key usang): %s — hapus dengan: sentinel keys remove <fingerprint>\n",
		len(stale), cfg.Collectors.SSH.KnownKeysFile, strings.Join(items, ", "))
}

func cmdScanOnce(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan-once", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", config.DefaultPath, "file sentinel.conf")
	fromStart := fs.Bool("from-start", false, "baca log dari awal file (uji aturan pada log lama)")
	only := fs.String("only", "", "hanya sumber ini (dipisah koma)")
	summary := fs.Bool("summary", false, "ringkas: berapa pesan yang akan dikirim, bukan JSON per temuan")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := loadConfig(*path)
	if err != nil {
		fmt.Fprintln(stderr, "scan-once:", err)
		return 1
	}
	return scanOnce(cfg, *fromStart, *only, *summary, stdout, stderr)
}

// scanOnce menjalankan tiap sumber satu kali dengan state kosong dan mencetak
// observasi sebagai JSON per baris (atau ringkasan). Tidak menulis state/spool.
func scanOnce(cfg config.Config, fromStart bool, only string, summary bool, stdout, stderr io.Writer) int {
	collectors, err := agent.BuildCollectors(cfg)
	if err != nil {
		fmt.Fprintln(stderr, "scan-once:", err)
		return 1
	}
	want := map[string]bool{}
	for _, n := range strings.Split(only, ",") {
		if n = strings.TrimSpace(n); n != "" {
			want[n] = true
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	enc := json.NewEncoder(stdout)
	var all []collector.Observation
	total, failed := 0, 0
	for _, c := range collectors {
		if len(want) > 0 && !want[c.Name()] {
			continue
		}
		state := ""
		if fs, ok := c.(collector.FromStart); ok && fromStart {
			state = fs.FromStartState()
		} else if c.Name() == "crowdsec" {
			continue // stream CrowdSec bersifat stateful di LAPI: jangan digeser oleh uji
		}
		obs, _, err := c.Collect(ctx, state, time.Now())
		if err != nil {
			failed++
			fmt.Fprintf(stderr, "scan-once: sumber %s: %v\n", c.Name(), err)
		}
		for _, o := range obs {
			total++
			if summary {
				all = append(all, o)
				continue
			}
			_ = enc.Encode(map[string]any{
				"collector": c.Name(), "rule_id": o.RuleID, "severity": o.Severity,
				"title": collector.Clean(o.Title, 200), "attributes": o.Attributes,
			})
		}
	}
	if summary {
		printSummary(cfg, all, stdout)
	}
	fmt.Fprintf(stderr, "scan-once: %d temuan, %d sumber error\n", total, failed)
	if failed > 0 {
		return 1
	}
	return 0
}

// printSummary memperkirakan pesan yang dikirim bila semua temuan terjadi
// dalam satu jendela penggabungan, memakai mesin aturan yang sama dengan agen.
func printSummary(cfg config.Config, obs []collector.Observation, stdout io.Writer) {
	engine := agent.BuildEngine(cfg, "scan-once")
	engine.Silenced = nil
	// Hitung pesan, bukan salinan per saluran. Tanpa saluran terkonfigurasi,
	// critical dan warn tetap dihitung seolah ada satu saluran.
	for _, sev := range []event.Severity{event.Critical, event.Warn, event.Info} {
		r := engine.Routes[sev]
		switch {
		case len(r.Channels) > 0:
			r.Channels = r.Channels[:1]
		case sev != event.Info:
			r.Channels = []string{"(saluran)"}
		}
		engine.Routes[sev] = r
	}
	now := time.Now()
	first, _ := engine.Decide(obs, now)
	rollup, _ := engine.Tick(now.Add(cfg.Notify.Cooldown + time.Second))
	perRule := map[string][2]int{}
	for _, o := range obs {
		v := perRule[o.RuleID]
		v[0]++
		perRule[o.RuleID] = v
	}
	for _, m := range append(first.Outbox, rollup.Outbox...) {
		var env alert.Envelope
		if json.Unmarshal(m.Body, &env) == nil && env.Alert != nil {
			v := perRule[env.Alert.RuleID]
			v[1]++
			perRule[env.Alert.RuleID] = v
		}
	}
	rulesSorted := make([]string, 0, len(perRule))
	for r := range perRule {
		rulesSorted = append(rulesSorted, r)
	}
	sort.Strings(rulesSorted)
	fmt.Fprintf(stdout, "%d temuan menjadi %d alert segera + %d ringkasan \"masih berlangsung\" (per saluran).\n",
		len(obs), len(first.Outbox), len(rollup.Outbox))
	fmt.Fprintf(stdout, "Dengan penggabungan per pesan, pengiriman nyata lebih sedikit lagi.\n\n%-30s %8s %8s\n", "aturan", "temuan", "alert")
	for _, r := range rulesSorted {
		fmt.Fprintf(stdout, "%-30s %8d %8d\n", r, perRule[r][0], perRule[r][1])
	}
}

func testNotify(cfg config.Config, stdout, stderr io.Writer) int {
	senders, err := agent.BuildSenders(cfg)
	if err != nil {
		fmt.Fprintln(stderr, "test-notify:", err)
		return 1
	}
	a := alert.Alert{
		Host: cfg.HostLabel, RuleID: "agent.test", Type: "agent", Severity: "info",
		Title: "Pesan uji Sentinel Guard dari " + cfg.HostLabel, OccurredAt: time.Now(),
		Attributes: map[string]any{"catatan": "Jika pesan ini sampai, saluran sudah benar."},
	}
	subject, body := alert.FormatAlerts([]alert.Alert{a}, cfg.Location)
	code := 0
	for _, s := range senders {
		ctx, cancel := context.WithTimeout(context.Background(), cfg.Notify.SendTimeout)
		err := s.Send(ctx, "[TEST] "+subject, body)
		cancel()
		if err != nil {
			code = 1
			fmt.Fprintf(stdout, "%-9s GAGAL: %v\n", s.Name(), err)
		} else {
			fmt.Fprintf(stdout, "%-9s terkirim\n", s.Name())
		}
	}
	if url, err := cfg.Env.DeadmanURL(); err == nil && url != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := agentDeadman(url).Ping(ctx, true, "test-notify")
		cancel()
		if err != nil {
			code = 1
			fmt.Fprintf(stdout, "%-9s GAGAL: %v\n", "dead-man", err)
		} else {
			fmt.Fprintf(stdout, "%-9s ping OK\n", "dead-man")
		}
	}
	if len(senders) == 0 {
		fmt.Fprintln(stdout, "tidak ada saluran aktif: isi TELEGRAM_* atau SMTP_* di", cfg.Path)
		return 1
	}
	return code
}

func silence(cfg config.Config, args []string, stdout, stderr io.Writer) int {
	read := agent.SilenceReader(cfg.StateDir)
	if len(args) == 0 || args[0] == "status" {
		if s, ok := read(time.Now()); ok {
			fmt.Fprintf(stdout, "mode senyap AKTIF sampai %s (%s)\n", s.Until.In(cfg.Location).Format("2006-01-02 15:04"), s.Reason)
		} else {
			fmt.Fprintln(stdout, "mode senyap tidak aktif")
		}
		return 0
	}
	if args[0] == "off" {
		if err := agent.ClearSilence(cfg.StateDir); err != nil {
			fmt.Fprintln(stderr, "silence:", err)
			return 1
		}
		fmt.Fprintln(stdout, "mode senyap dimatikan")
		return 0
	}
	d, err := time.ParseDuration(args[0])
	if err != nil || d <= 0 || d > 24*time.Hour {
		fmt.Fprintln(stderr, "silence: durasi harus antara 1m dan 24h, mis. 30m")
		return 2
	}
	reason := strings.TrimSpace(strings.Join(args[1:], " "))
	if reason == "" {
		reason = "tanpa alasan"
	}
	reason = collector.Clean(reason, 80)
	until := time.Now().Add(d)
	if err := agent.SetSilence(cfg.StateDir, until, reason); err != nil {
		fmt.Fprintln(stderr, "silence:", err)
		return 1
	}
	fmt.Fprintf(stdout, "mode senyap aktif sampai %s (%s). Alert critical tetap dikirim; lainnya masuk ringkasan harian.\n",
		until.In(cfg.Location).Format("15:04"), reason)
	return 0
}
