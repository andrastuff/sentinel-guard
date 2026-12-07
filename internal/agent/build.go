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
	"github.com/andrastuff/sentinel-guard/internal/sink"
)

// BuildCollectors membuat collector aktif dari konfigurasi.
func BuildCollectors(cfg config.Config) ([]collector.Collector, error) {
	c := cfg.Collectors
	var out []collector.Collector
	if c.SSH.Enabled {
		out = append(out, &collector.SSH{AuthLog: c.SSH.AuthLog, KnownKeysFile: c.SSH.KnownKeysFile, Interval: c.SSH.Every})
	}
	if c.Persistence.Enabled {
		ioc, err := config.CompileAll(c.Persistence.IOC)
		if err != nil {
			return nil, err
		}
		var watch []collector.WatchRule
		for _, w := range c.Persistence.Watch {
			watch = append(watch, collector.WatchRule{Glob: w.Glob, Severity: event.Severity(w.Severity), ScanIOC: w.ScanIOC})
		}
		out = append(out, &collector.Persistence{Watch: watch, IOC: ioc, KnownKeysFile: c.SSH.KnownKeysFile, Interval: c.Persistence.Every})
	}
	if c.Process.Enabled {
		allow, err := config.CompileAll(c.Process.Allow)
		if err != nil {
			return nil, err
		}
		out = append(out, &collector.Process{ProcRoot: c.Process.ProcRoot, WatchUsers: c.Process.WatchUsers,
			Allow: allow, TmpDirs: c.Process.TmpDirs, Interval: c.Process.Every})
	}
	if c.Listen.Enabled {
		out = append(out, &collector.Listen{ProcRoot: c.Listen.ProcRoot, Interval: c.Listen.Every})
	}
	if c.WebLog.Enabled {
		w := c.WebLog
		lists := make([][]string, 0, 4)
		lists = append(lists, w.IOC, w.PHPAllow, w.SensitiveOK, w.AdminAction)
		compiled := make([][]*regexp.Regexp, len(lists))
		for i, l := range lists {
			re, err := config.CompileAll(l)
			if err != nil {
				return nil, err
			}
			compiled[i] = re
		}
		ignore := map[string]bool{}
		for _, ip := range w.IgnoreIPs {
			ignore[strings.TrimSpace(ip)] = true
		}
		out = append(out, &collector.WebLog{Globs: w.Globs, IOC: compiled[0], PHPAllow: compiled[1], SensitiveOK: compiled[2],
			AdminAction: compiled[3], ScanThreshold: w.ScanThreshold, EnumThreshold: w.EnumThreshold, IgnoreIPs: ignore, Interval: w.Every})
	}
	if c.AppLog.Enabled {
		rce, err := config.CompileAll(c.AppLog.RCE)
		if err != nil {
			return nil, err
		}
		out = append(out, &collector.AppLog{Globs: c.AppLog.Globs, RCE: rce, DecryptThreshold: c.AppLog.DecryptThreshold, Interval: c.AppLog.Every})
	}
	if c.Vault.Enabled {
		out = append(out, &collector.Vault{Addr: c.Vault.Addr, Interval: c.Vault.Every, Client: &http.Client{Timeout: 5 * time.Second}})
	}
	return out, nil
}

// BuildSenders membuat sink manusia yang aktif menurut file .env.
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
