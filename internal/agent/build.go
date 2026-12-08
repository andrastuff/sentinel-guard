package agent

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/config"
	"github.com/andrastuff/sentinel-guard/internal/event"
	"github.com/andrastuff/sentinel-guard/internal/rules"
	"github.com/andrastuff/sentinel-guard/internal/sink"
)

// BuildCollectors membuat collector aktif dari konfigurasi.
func BuildCollectors(cfg config.Config) ([]collector.Collector, error) {
	c := cfg.Collectors
	var out []collector.Collector
	compile := func(lists ...[]string) ([][]*regexp.Regexp, error) {
		res := make([][]*regexp.Regexp, len(lists))
		for i, l := range lists {
			re, err := config.CompileAll(l)
			if err != nil {
				return nil, err
			}
			res[i] = re
		}
		return res, nil
	}
	if c.SSH.Enabled {
		out = append(out, &collector.SSH{AuthLog: c.SSH.AuthLog, KnownKeysFile: c.SSH.KnownKeysFile, Interval: c.SSH.Every})
	}
	if c.Persistence.Enabled {
		re, err := compile(c.Persistence.IOC)
		if err != nil {
			return nil, err
		}
		var watch []collector.WatchRule
		for _, w := range c.Persistence.Watch {
			watch = append(watch, collector.WatchRule{Glob: w.Glob, Severity: event.Severity(w.Severity), ScanIOC: w.ScanIOC})
		}
		out = append(out, &collector.Persistence{Watch: watch, IOC: re[0], KnownKeysFile: c.SSH.KnownKeysFile, Interval: c.Persistence.Every})
	}
	if c.Process.Enabled {
		re, err := compile(c.Process.Allow)
		if err != nil {
			return nil, err
		}
		out = append(out, &collector.Process{ProcRoot: c.Process.ProcRoot, WatchUsers: c.Process.WatchUsers,
			Allow: re[0], Suspicious: c.Process.Suspicious, TmpDirs: c.Process.TmpDirs, Interval: c.Process.Every})
	}
	if c.Listen.Enabled {
		out = append(out, &collector.Listen{ProcRoot: c.Listen.ProcRoot, Interval: c.Listen.Every})
	}
	if c.WebLog.Enabled {
		w := c.WebLog
		re, err := compile(w.IOC, w.PHPAllow, w.SensitiveOK, w.AdminAction)
		if err != nil {
			return nil, err
		}
		out = append(out, &collector.WebLog{Globs: w.Globs, IOC: re[0], PHPAllow: re[1], SensitiveOK: re[2], AdminAction: re[3],
			ScanThreshold: w.ScanThreshold, EnumThreshold: w.EnumThreshold, IgnoreIPs: set(w.IgnoreIPs), TrustedIPs: set(w.TrustedIPs),
			PHPExec: w.PHPExec, Interval: w.Every})
	}
	if c.AppLog.Enabled {
		re, err := compile(c.AppLog.RCE)
		if err != nil {
			return nil, err
		}
		out = append(out, &collector.AppLog{Globs: c.AppLog.Globs, RCE: re[0], DecryptThreshold: c.AppLog.DecryptThreshold, Interval: c.AppLog.Every})
	}
	if c.Audit.Enabled {
		re, err := compile(c.Audit.Allow)
		if err != nil {
			return nil, err
		}
		out = append(out, &collector.Audit{Log: c.Audit.Log, KeySeverity: c.Audit.KeySeverity, WebUsers: c.Audit.WebUsers,
			Allow: re[0], Suspicious: c.Audit.Suspicious, Interval: c.Audit.Every})
	}
	if c.CrowdSec.Enabled {
		cs := &collector.CrowdSec{LAPI: c.CrowdSec.LAPI, APIKey: c.CrowdSec.APIKey,
			IgnoreOrigins: c.CrowdSec.IgnoreOrigins, Interval: c.CrowdSec.Every}
		if c.CrowdSec.AlertDetails {
			cs.AlertsCredsPath = collector.DefaultCrowdSecAlertsCreds
		}
		out = append(out, cs)
	}
	if c.Vault.Enabled {
		out = append(out, &collector.Vault{Addr: c.Vault.Addr, Interval: c.Vault.Every, Client: &http.Client{Timeout: 5 * time.Second}})
	}
	return out, nil
}

// BuildSenders membuat saluran manusia yang terkonfigurasi.
func BuildSenders(cfg config.Config) ([]sink.Sender, error) {
	var out []sink.Sender
	email, err := cfg.Env.EmailConfig()
	if err != nil {
		return nil, fmt.Errorf("email: %w", err)
	}
	if email != nil {
		out = append(out, sink.NewEmail(*email))
	}
	token, chat, ok, err := cfg.Env.Telegram()
	if err != nil {
		return nil, fmt.Errorf("telegram: %w", err)
	}
	if ok {
		out = append(out, sink.NewTelegram(token, chat, "", nil))
	}
	return out, nil
}

// BuildEngine membuat mesin aturan dari konfigurasi.
func BuildEngine(cfg config.Config, bootID string) *rules.Engine {
	routes := map[event.Severity]rules.Route{}
	for sev, r := range cfg.Notify.Routes {
		routes[event.Severity(sev)] = rules.Route{Channels: r.Channels, Digest: r.Digest}
	}
	return &rules.Engine{
		Host: cfg.HostLabel, BootID: bootID, Routes: routes, WarnDelay: cfg.Notify.WarnDelay,
		Cooldown: cfg.Notify.Cooldown, Overrides: cfg.Rules.Severity, Silenced: SilenceReader(cfg.StateDir),
		Realtime: cfg.Rules.Realtime, AllChannels: cfg.Notify.Channels,
	}
}

func set(list []string) map[string]bool {
	m := map[string]bool{}
	for _, v := range list {
		if v = strings.TrimSpace(v); v != "" {
			m[v] = true
		}
	}
	return m
}
