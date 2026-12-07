// Package config loads and validates the Sentinel agent configuration.
package config

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

const (
	DefaultPath   = "/etc/sentinel-guard/sentinel.toml"
	maxConfigSize = 64 * 1024
	maxTokenSize  = 4096
)

var bearerTokenPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

type Config struct {
	StateDir       string        `toml:"state_dir"`
	HeartbeatEvery time.Duration `toml:"heartbeat_every"`
	// HostLabel adalah nama host yang tampil di notifikasi (bukan identitas webhook).
	HostLabel string `toml:"host_label"`
	// EnvFile berisi kredensial sink (SMTP, Telegram, dead-man). Relatif terhadap file TOML.
	EnvFile    string     `toml:"env_file"`
	Spool      Spool      `toml:"spool"`
	Webhook    Webhook    `toml:"webhook"`
	Notify     Notify     `toml:"notify"`
	Rules      Rules      `toml:"rules"`
	Collectors Collectors `toml:"collectors"`

	// Env adalah isi EnvFile yang sudah dimuat. Tidak pernah dicetak.
	Env Env `toml:"-"`
}

type Spool struct {
	MaxBytes int64         `toml:"max_bytes"`
	MaxAge   time.Duration `toml:"max_age"`
}

// Webhook opsional: kosongkan url untuk mode tanpa penerima (hanya notifikasi).
type Webhook struct {
	URL       string        `toml:"url"`
	TokenFile string        `toml:"token_file"`
	Timeout   time.Duration `toml:"timeout"`
}

func (w Webhook) Enabled() bool { return strings.TrimSpace(w.URL) != "" }

type Notify struct {
	// MinSeverity: observasi dengan severity ini atau lebih tinggi dikirim segera.
	// Di bawahnya masuk digest harian.
	MinSeverity string        `toml:"min_severity"`
	Cooldown    time.Duration `toml:"cooldown"`
	// DigestHour jam lokal (0-23) pengiriman ringkasan harian; -1 untuk mematikan.
	DigestHour   int           `toml:"digest_hour"`
	DeadmanEvery time.Duration `toml:"deadman_every"`
	SendTimeout  time.Duration `toml:"send_timeout"`
}

type Rules struct {
	// Severity menimpa severity bawaan per rule_id. Nilai "off" mematikan rule.
	Severity map[string]string `toml:"severity"`
}

type Collectors struct {
	SSH         SSH         `toml:"ssh"`
	Persistence Persistence `toml:"persistence"`
	Process     Process     `toml:"process"`
	Listen      Listen      `toml:"listen"`
	WebLog      WebLog      `toml:"weblog"`
	AppLog      AppLog      `toml:"applog"`
	Vault       Vault       `toml:"vault"`
}

type SSH struct {
	Enabled bool          `toml:"enabled"`
	Every   time.Duration `toml:"every"`
	AuthLog string        `toml:"auth_log"`
	// KnownKeysFile: satu fingerprint per baris ("SHA256:... label"). Relatif terhadap file TOML.
	KnownKeysFile string `toml:"known_keys_file"`
}

type Watch struct {
	Glob     string `toml:"glob"`
	Severity string `toml:"severity"`
	// ScanIOC memeriksa isi file (maks 1 MiB) terhadap Persistence.IOC.
	ScanIOC bool `toml:"scan_ioc"`
}

type Persistence struct {
	Enabled bool          `toml:"enabled"`
	Every   time.Duration `toml:"every"`
	Watch   []Watch       `toml:"watch"`
	IOC     []string      `toml:"ioc"`
}

type Process struct {
	Enabled    bool          `toml:"enabled"`
	Every      time.Duration `toml:"every"`
	ProcRoot   string        `toml:"proc_root"`
	WatchUsers []string      `toml:"watch_users"`
	Allow      []string      `toml:"allow"`
	TmpDirs    []string      `toml:"tmp_dirs"`
}

type Listen struct {
	Enabled  bool          `toml:"enabled"`
	Every    time.Duration `toml:"every"`
	ProcRoot string        `toml:"proc_root"`
}

type WebLog struct {
	Enabled       bool          `toml:"enabled"`
	Every         time.Duration `toml:"every"`
	Globs         []string      `toml:"globs"`
	IOC           []string      `toml:"ioc"`
	PHPAllow      []string      `toml:"php_allow"`
	SensitiveOK   []string      `toml:"sensitive_ok"`
	AdminAction   []string      `toml:"admin_action"`
	ScanThreshold int           `toml:"scan_threshold"`
	EnumThreshold int           `toml:"enum_threshold"`
	IgnoreIPs     []string      `toml:"ignore_ips"`
}

type AppLog struct {
	Enabled          bool          `toml:"enabled"`
	Every            time.Duration `toml:"every"`
	Globs            []string      `toml:"globs"`
	RCE              []string      `toml:"rce"`
	DecryptThreshold int           `toml:"decrypt_threshold"`
}

type Vault struct {
	Enabled bool          `toml:"enabled"`
	Every   time.Duration `toml:"every"`
	Addr    string        `toml:"addr"`
}

var severities = map[string]bool{"info": true, "warn": true, "critical": true}

func Load(path string) (Config, error) {
	data, err := readLimited(path, maxConfigSize)
	if err != nil {
		return Config{}, fmt.Errorf("read configuration: %w", err)
	}
	cfg := Defaults()
	metadata, err := toml.Decode(string(data), &cfg)
	if err != nil {
		var parseError toml.ParseError
		if errors.As(err, &parseError) {
			return Config{}, fmt.Errorf("invalid TOML near line %d", parseError.Position.Line)
		}
		return Config{}, errors.New("invalid TOML configuration")
	}
	if unknown := metadata.Undecoded(); len(unknown) != 0 {
		return Config{}, fmt.Errorf("unknown configuration key %q", unknown[0].String())
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	dir := filepath.Dir(path)
	cfg.Webhook.TokenFile = relativeTo(dir, cfg.Webhook.TokenFile)
	cfg.Collectors.SSH.KnownKeysFile = relativeTo(dir, cfg.Collectors.SSH.KnownKeysFile)
	if cfg.EnvFile != "" {
		cfg.EnvFile = relativeTo(dir, cfg.EnvFile)
		env, err := LoadEnv(cfg.EnvFile)
		if err != nil {
			return Config{}, err
		}
		cfg.Env = env
	}
	if cfg.HostLabel == "" {
		if name, err := os.Hostname(); err == nil {
			cfg.HostLabel = name
		}
	}
	return cfg, nil
}

func relativeTo(dir, path string) string {
	if path == "" || filepath.IsAbs(path) || strings.HasPrefix(path, "/") {
		return path
	}
	return filepath.Join(dir, path)
}

func (cfg Config) validate() error {
	switch {
	case strings.TrimSpace(cfg.StateDir) == "":
		return errors.New("state_dir must not be empty")
	case cfg.HeartbeatEvery < time.Second:
		return errors.New("heartbeat_every must be at least 1s")
	case cfg.Spool.MaxBytes <= 0:
		return errors.New("spool.max_bytes must be positive")
	case cfg.Spool.MaxAge <= 0:
		return errors.New("spool.max_age must be positive")
	case cfg.Webhook.Timeout <= 0:
		return errors.New("webhook.timeout must be positive")
	case len(cfg.HostLabel) > 64:
		return errors.New("host_label must be at most 64 characters")
	}
	if cfg.Webhook.Enabled() {
		if strings.TrimSpace(cfg.Webhook.TokenFile) == "" {
			return errors.New("webhook.token_file must not be empty")
		}
		endpoint, err := url.Parse(cfg.Webhook.URL)
		if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil ||
			endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
			return errors.New("webhook.url must be an absolute HTTPS URL without credentials, a query, or a fragment")
		}
	}
	n := cfg.Notify
	switch {
	case !severities[n.MinSeverity]:
		return errors.New("notify.min_severity must be info, warn or critical")
	case n.Cooldown < 0:
		return errors.New("notify.cooldown must not be negative")
	case n.DigestHour < -1 || n.DigestHour > 23:
		return errors.New("notify.digest_hour must be -1 or 0-23")
	case n.DeadmanEvery < 10*time.Second:
		return errors.New("notify.deadman_every must be at least 10s")
	case n.SendTimeout <= 0:
		return errors.New("notify.send_timeout must be positive")
	}
	for rule, sev := range cfg.Rules.Severity {
		if sev != "off" && !severities[sev] {
			return fmt.Errorf("rules.severity %q must be info, warn, critical or off", rule)
		}
	}
	c := cfg.Collectors
	for name, every := range map[string]time.Duration{
		"ssh": c.SSH.Every, "persistence": c.Persistence.Every, "process": c.Process.Every,
		"listen": c.Listen.Every, "weblog": c.WebLog.Every, "applog": c.AppLog.Every, "vault": c.Vault.Every,
	} {
		if every < time.Second {
			return fmt.Errorf("collectors.%s.every must be at least 1s", name)
		}
	}
	for _, w := range c.Persistence.Watch {
		if strings.TrimSpace(w.Glob) == "" || !severities[w.Severity] {
			return errors.New("collectors.persistence.watch needs glob and severity info/warn/critical")
		}
		if _, err := filepath.Match(w.Glob, ""); err != nil {
			return fmt.Errorf("collectors.persistence.watch glob %q is invalid", w.Glob)
		}
	}
	for key, list := range map[string][]string{
		"persistence.ioc": c.Persistence.IOC, "process.allow": c.Process.Allow,
		"weblog.ioc": c.WebLog.IOC, "weblog.php_allow": c.WebLog.PHPAllow,
		"weblog.sensitive_ok": c.WebLog.SensitiveOK, "weblog.admin_action": c.WebLog.AdminAction,
		"applog.rce": c.AppLog.RCE,
	} {
		if _, err := CompileAll(list); err != nil {
			return fmt.Errorf("collectors.%s: %w", key, err)
		}
	}
	if c.WebLog.ScanThreshold < 1 || c.WebLog.EnumThreshold < 1 || c.AppLog.DecryptThreshold < 1 {
		return errors.New("collector thresholds must be positive")
	}
	if c.Vault.Enabled {
		if u, err := url.Parse(c.Vault.Addr); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("collectors.vault.addr must be an http(s) URL")
		}
	}
	return nil
}

// CompileAll mengompilasi daftar regex; pesan error tidak memuat isi pola panjang.
func CompileAll(patterns []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for i, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("pattern #%d is not a valid regular expression", i+1)
		}
		out = append(out, re)
	}
	return out, nil
}

// ReadBearerToken returns the credential without including its contents in errors.
func (webhook Webhook) ReadBearerToken() (string, error) {
	data, err := readLimited(webhook.TokenFile, maxTokenSize)
	if err != nil {
		return "", fmt.Errorf("read webhook token file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if !bearerTokenPattern.MatchString(token) {
		return "", errors.New("webhook token file must contain one bearer token")
	}
	return token, nil
}

func readLimited(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds %d bytes", limit)
	}
	return data, nil
}
