package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/agent"
	"github.com/andrastuff/sentinel-guard/internal/alert"
	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/config"
)

const version = "0.1.0-dev"

const usage = `usage:
  sentinel version
  sentinel check-config [-config path]   validasi config, .env, dan collector
  sentinel run          [-config path]   jalankan agen (systemd)
  sentinel scan-once    [-config path] [-from-start] [-only name,name]
                                          satu putaran collector, cetak temuan, tanpa kirim/simpan
  sentinel test-notify  [-config path]   kirim pesan uji ke semua sink (email/Telegram/dead-man)`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(stdout, "sentinel", version)
		return 0
	}
	if len(args) > 0 {
		switch args[0] {
		case "check-config", "run", "scan-once", "test-notify":
			return runConfigured(args[0], args[1:], stdout, stderr)
		}
	}
	fmt.Fprintln(stderr, usage)
	return 2
}

func runConfigured(command string, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", config.DefaultPath, "TOML configuration file")
	fromStart := flags.Bool("from-start", false, "scan-once: baca log dari awal file (bukan dari akhir)")
	only := flags.String("only", "", "scan-once: hanya collector ini (dipisah koma)")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "%s: unexpected positional arguments\n", command)
		return 2
	}
	cfg, err := config.Load(*path)
	if err == nil && command == "check-config" && cfg.Webhook.Enabled() {
		_, err = cfg.Webhook.ReadBearerToken()
	}
	if err != nil {
		fmt.Fprintln(stderr, command+":", err)
		return 1
	}
	switch command {
	case "check-config":
		return checkConfig(cfg, stdout, stderr)
	case "scan-once":
		return scanOnce(cfg, *fromStart, *only, stdout, stderr)
	case "test-notify":
		return testNotify(cfg, stdout, stderr)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	if err := agent.Run(ctx, cfg, version, logger); err != nil {
		logger.Error("agent stopped", "error", err)
		return 1
	}
	return 0
}

func checkConfig(cfg config.Config, stdout, stderr io.Writer) int {
	collectors, err := agent.BuildCollectors(cfg)
	if err != nil {
		fmt.Fprintln(stderr, "check-config:", err)
		return 1
	}
	senders, err := agent.BuildSenders(cfg)
	if err != nil {
		fmt.Fprintln(stderr, "check-config:", err)
		return 1
	}
	deadman, err := cfg.Env.DeadmanURL()
	if err != nil {
		fmt.Fprintln(stderr, "check-config:", err)
		return 1
	}
	var names, sinks []string
	for _, c := range collectors {
		names = append(names, fmt.Sprintf("%s(%s)", c.Name(), c.Every()))
	}
	for _, s := range senders {
		sinks = append(sinks, s.Name())
	}
	known, _ := collector.LoadKnownKeys(cfg.Collectors.SSH.KnownKeysFile)
	fmt.Fprintln(stdout, "configuration valid")
	fmt.Fprintf(stdout, "  host_label : %s\n  collectors : %s\n  sinks      : %s\n  dead-man   : %v\n  webhook    : %v\n  known keys : %d\n  notify     : >= %s segera, cooldown %s, digest jam %d\n",
		cfg.HostLabel, strings.Join(names, " "), orNone(sinks), deadman != "", cfg.Webhook.Enabled(), len(known),
		cfg.Notify.MinSeverity, cfg.Notify.Cooldown, cfg.Notify.DigestHour)
	if len(known) == 0 && cfg.Collectors.SSH.Enabled {
		fmt.Fprintln(stdout, "  PERINGATAN : known_keys_file kosong/tidak ada, login dengan key asing TIDAK akan ditandai critical")
	}
	return 0
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "(tidak ada — hanya tercatat lokal)"
	}
	return strings.Join(s, ", ")
}

// scanOnce menjalankan tiap collector satu kali dengan state kosong dan
// mencetak observasi sebagai JSON per baris. Tidak menulis state/spool.
func scanOnce(cfg config.Config, fromStart bool, only string, stdout, stderr io.Writer) int {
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
	total, failed := 0, 0
	for _, c := range collectors {
		if len(want) > 0 && !want[c.Name()] {
			continue
		}
		state := ""
		if fs, ok := c.(collector.FromStart); ok && fromStart {
			state = fs.FromStartState()
		}
		obs, _, err := c.Collect(ctx, state, time.Now())
		if err != nil {
			failed++
			fmt.Fprintf(stderr, "scan-once: collector %s: %v\n", c.Name(), err)
		}
		for _, o := range obs {
			total++
			_ = enc.Encode(map[string]any{
				"collector": c.Name(), "rule_id": o.RuleID, "severity": o.Severity,
				"title": collector.Clean(o.Title, 200), "attributes": o.Attributes,
			})
		}
	}
	fmt.Fprintf(stderr, "scan-once: %d temuan, %d collector error\n", total, failed)
	if failed > 0 {
		return 1
	}
	return 0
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
		Attributes: map[string]any{"note": "Jika pesan ini sampai, sink sudah benar."},
	}
	subject, body := alert.FormatAlerts([]alert.Alert{a}, time.Local)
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
		dm := agentDeadman(url)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := dm.Ping(ctx, true, "test-notify")
		cancel()
		if err != nil {
			code = 1
			fmt.Fprintf(stdout, "%-9s GAGAL: %v\n", "dead-man", err)
		} else {
			fmt.Fprintf(stdout, "%-9s ping OK\n", "dead-man")
		}
	}
	if len(senders) == 0 {
		fmt.Fprintln(stdout, "tidak ada sink aktif: isi SMTP_* / TELEGRAM_* di file .env")
		return 1
	}
	return code
}
