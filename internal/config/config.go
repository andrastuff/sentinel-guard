// Package config memuat konfigurasi agen dari satu file .env (KEY=VALUE).
// Semua nilai punya bawaan aman; bagian bertanda "auto" dideteksi dari host.
package config

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // SENTINEL_TZ tetap jalan di host tanpa paket tzdata
)

const (
	DefaultPath = "/etc/sentinel-guard/sentinel.conf"
	// LegacyPath adalah nama lama: dibaca bila sentinel.conf belum ada,
	// dan diganti namanya oleh sentinel install.
	LegacyPath = "/etc/sentinel-guard/sentinel.env"
	// RulesName adalah daftar aturan di folder yang sama dengan sentinel.conf.
	RulesName    = "rules.conf"
	maxTokenSize = 4096
)

// SourceNames adalah semua sumber deteksi, dalam urutan tampilan.
var SourceNames = []string{"ssh", "persistence", "process", "listen", "weblog", "applog", "auditd", "crowdsec", "vault"}

var bearerTokenPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

type Config struct {
	Path           string // file .env yang dimuat ("" = hanya environment)
	HostLabel      string
	Mode           string // low, medium, high (SENTINEL_MODE)
	StateDir       string
	Location       *time.Location
	Profiles       []string
	Sources        []string
	HeartbeatEvery time.Duration
	Spool          Spool
	Webhook        Webhook
	Notify         Notify
	Rules          Rules
	Collectors     Collectors

	// Env adalah isi file .env + environment. Tidak pernah dicetak.
	Env Env
	// Warnings berisi hal yang perlu diperiksa tetapi tidak menghentikan agen.
	Warnings []string
}

type Spool struct {
	MaxBytes int64
	MaxAge   time.Duration
}

// Webhook opsional: URL kosong = tanpa penerima (hanya notifikasi).
type Webhook struct {
	URL     string
	Timeout time.Duration
	token   string
}

func (w Webhook) Enabled() bool { return strings.TrimSpace(w.URL) != "" }

// ReadBearerToken mengembalikan token tanpa memasukkan isinya ke pesan error.
func (w Webhook) ReadBearerToken() (string, error) {
	token := strings.TrimSpace(w.token)
	if token == "" || len(token) > maxTokenSize || !bearerTokenPattern.MatchString(token) {
		return "", errors.New("WEBHOOK_TOKEN must contain one bearer token")
	}
	return token, nil
}

// Route menentukan ke mana alert dengan satu severity dikirim.
type Route struct {
	Channels []string
	Digest   bool
}

type Notify struct {
	Channels     []string         // saluran manusia yang terkonfigurasi (telegram, email)
	Routes       map[string]Route // per severity: info, warn, critical
	Cooldown     time.Duration
	WarnDelay    time.Duration
	DigestHour   int // -1 = ringkasan harian mati
	DigestMinute int
	DeadmanEvery time.Duration
	SendTimeout  time.Duration
}

type Rules struct {
	// Severity menimpa severity bawaan per rule_id. Nilai "off" mematikan rule.
	Severity map[string]string
	// Realtime: aturan yang dikirim saat itu juga di mode apa pun.
	Realtime map[string]bool
	// File adalah lokasi rules.conf (boleh belum ada: bawaan katalog dipakai).
	File string
}

type Collectors struct {
	SSH         SSH
	Persistence Persistence
	Process     Process
	Listen      Listen
	WebLog      WebLog
	AppLog      AppLog
	Audit       Audit
	CrowdSec    CrowdSec
	Vault       Vault

	webUserCandidates []string
}

type SSH struct {
	Enabled bool
	Every   time.Duration
	AuthLog string
	// KnownKeysFile: satu fingerprint per baris ("SHA256:... label").
	KnownKeysFile string
}

type Watch struct {
	Glob     string
	Severity string
	// ScanIOC memeriksa isi file (maks 1 MiB) terhadap Persistence.IOC.
	ScanIOC bool
}

type Persistence struct {
	Enabled bool
	Every   time.Duration
	Watch   []Watch
	IOC     []string
}

type Process struct {
	Enabled    bool
	Every      time.Duration
	ProcRoot   string
	WatchUsers []string
	Allow      []string // regex baris perintah yang wajar untuk user web
	Suspicious []string // nama program yang selalu critical bila dijalankan user web
	TmpDirs    []string
}

type Listen struct {
	Enabled  bool
	Every    time.Duration
	ProcRoot string
}

type WebLog struct {
	Enabled       bool
	Every         time.Duration
	Globs         []string
	IOC           []string
	PHPExec       bool
	PHPAllow      []string
	SensitiveOK   []string
	AdminAction   []string
	ScanThreshold int
	EnumThreshold int
	IgnoreIPs     []string
	TrustedIPs    []string
}

type AppLog struct {
	Enabled          bool
	Every            time.Duration
	Globs            []string
	RCE              []string
	DecryptThreshold int
}

type Audit struct {
	Enabled     bool
	Every       time.Duration
	Log         string
	KeySeverity map[string]string // key -> critical|warn|info|ignore|exec
	WebUsers    []string
	Allow       []string
	Suspicious  []string
}

type CrowdSec struct {
	Enabled       bool
	Every         time.Duration
	LAPI          string
	APIKey        string
	IgnoreOrigins []string
	// AlertDetails: ambil detail alert (path, jumlah event) dengan kredensial
	// mesin CrowdSec. Kredensial itu bisa menulis ke LAPI, jadi harus dinyalakan sendiri.
	AlertDetails bool
}

type Vault struct {
	Enabled bool
	Every   time.Duration
	Addr    string
}

var severities = map[string]bool{"info": true, "warn": true, "critical": true}

// Load membaca file .env (path kosong = hanya environment proses) dan
// mendeteksi host yang sedang berjalan.
func Load(path string) (Config, error) {
	return LoadWith(ResolvePath(path), RealHost(), os.LookupEnv)
}

// ResolvePath memakai nama lama sentinel.env bila sentinel.conf bawaan belum ada.
func ResolvePath(path string) string {
	if path == DefaultPath {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if _, err := os.Stat(LegacyPath); err == nil {
				return LegacyPath
			}
		}
	}
	return path
}

// LoadWith dipakai test: host dan environment bisa diganti.
func LoadWith(path string, h Host, lookup func(string) (string, bool)) (Config, error) {
	env := Env{}
	if path != "" {
		var err error
		if env, err = LoadEnv(path); err != nil {
			return Config{}, err
		}
	}
	for _, k := range Keys {
		if v, ok := lookup(k.Name); ok {
			env[k.Name] = v
		}
		if k.Secret {
			if v, ok := lookup(k.Name + "_FILE"); ok {
				env[k.Name+"_FILE"] = v
			}
		}
	}
	baseDir := "."
	if path != "" {
		baseDir = filepath.Dir(path)
	}
	missing, err := env.resolveSecretFiles(baseDir)
	if err != nil {
		return Config{}, err
	}
	// Rahasia yang filenya belum ada mematikan salurannya, bukan agennya.
	for _, m := range missing {
		if dep := secretDisables[m]; dep != "" {
			delete(env, dep)
		}
	}
	cfg := Defaults()
	cfg.Path = path
	cfg.Env = env
	if err := cfg.fromEnv(h, baseDir); err != nil {
		return Config{}, err
	}
	for _, m := range missing {
		cfg.warn("file rahasia %s_FILE=%s belum ada: %s mati sampai file dibuat", m, env.get(m+"_FILE"), secretOwner[m])
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (cfg *Config) warn(format string, args ...any) {
	cfg.Warnings = append(cfg.Warnings, fmt.Sprintf(format, args...))
}

func (cfg *Config) fromEnv(h Host, baseDir string) error {
	e := cfg.Env
	for name := range e {
		if !KnownKey(name) {
			cfg.warn("variabel %s tidak dikenal (salah ketik?)", name)
		}
	}
	sort.Strings(cfg.Warnings)

	cfg.HostLabel = e.get("SENTINEL_HOST_LABEL")
	if cfg.HostLabel == "" && h.Hostname != nil {
		if name, err := h.Hostname(); err == nil {
			cfg.HostLabel = name
		}
	}
	if v := e.get("SENTINEL_STATE_DIR"); v != "" {
		cfg.StateDir = v
	}
	if tz := e.get("SENTINEL_TZ"); tz != "" {
		loc, err := time.LoadLocation(tz)
		if err != nil {
			return errors.New("SENTINEL_TZ is not a known time zone (example: Asia/Jakarta)")
		}
		cfg.Location = loc
	}

	// Profil dan pola per stack.
	profiles, err := resolveList("SENTINEL_PROFILES", e.getOr("SENTINEL_PROFILES", "auto"), ProfileNames, func() []string { return DetectProfiles(h) })
	if err != nil {
		return err
	}
	if !contains(profiles, "linux") {
		profiles = append([]string{"linux"}, profiles...)
	}
	cfg.Profiles = profiles
	ApplyProfiles(cfg, h, profiles...)
	c := &cfg.Collectors

	webUsers := e.list("WEB_USERS")
	if len(webUsers) == 0 || (len(webUsers) == 1 && webUsers[0] == "auto") {
		webUsers = existingUsers(h, c.webUserCandidates)
	}
	c.Process.WatchUsers = webUsers
	c.Process.Allow = append(c.Process.Allow, wildcardsToRegexps(e.list("WEB_EXEC_ALLOW"))...)

	for sev, key := range map[string]string{"critical": "WATCH_CRITICAL", "warn": "WATCH_WARN"} {
		for _, g := range e.list(key) {
			c.Persistence.Watch = append(c.Persistence.Watch, Watch{Glob: g, Severity: sev})
		}
	}
	if ignore := e.list("WATCH_IGNORE"); len(ignore) > 0 {
		kept := c.Persistence.Watch[:0]
		for _, w := range c.Persistence.Watch {
			if !matchesAnyWildcard(ignore, w.Glob) {
				kept = append(kept, w)
			}
		}
		c.Persistence.Watch = kept
	}
	c.Persistence.IOC = append(c.Persistence.IOC, literalsToRegexps(e.list("IOC_FILE_STRINGS"))...)

	// Log web.
	if paths := e.list("WEBLOG_PATHS"); len(paths) > 0 && !(len(paths) == 1 && paths[0] == "auto") {
		c.WebLog.Globs = paths
	}
	c.WebLog.IOC = append(c.WebLog.IOC, pathWildcards(e.list("IOC_WEB_PATHS"))...)
	c.WebLog.AdminAction = append(c.WebLog.AdminAction, pathWildcards(e.list("WEBLOG_ADMIN_PATHS"))...)
	c.WebLog.IgnoreIPs = e.list("WEBLOG_IGNORE_IPS")
	trusted := e.list("WEBLOG_TRUSTED_IPS")
	if len(trusted) == 0 || (len(trusted) == 1 && trusted[0] == "auto") {
		trusted = []string{"127.0.0.1", "::1"}
		if h.Addrs != nil {
			if addrs, err := h.Addrs(); err == nil {
				for _, a := range addrs {
					if !contains(trusted, a) {
						trusted = append(trusted, a)
					}
				}
			}
		}
	}
	c.WebLog.TrustedIPs = trusted
	if c.WebLog.ScanThreshold, err = e.intOr("WEBLOG_SCAN_THRESHOLD", c.WebLog.ScanThreshold); err != nil {
		return err
	}
	if c.WebLog.EnumThreshold, err = e.intOr("WEBLOG_ENUM_THRESHOLD", c.WebLog.EnumThreshold); err != nil {
		return err
	}
	if paths := e.list("APPLOG_PATHS"); len(paths) > 0 && !(len(paths) == 1 && paths[0] == "auto") {
		c.AppLog.Globs = paths
	}

	// SSH.
	switch v := e.getOr("SSH_AUTH_LOG", "auto"); v {
	case "auto":
		c.SSH.AuthLog = "/var/log/auth.log"
		switch {
		case h.exists("/var/log/auth.log"):
			c.SSH.AuthLog = "/var/log/auth.log"
		case h.exists("/var/log/secure"):
			c.SSH.AuthLog = "/var/log/secure"
		case (h.exists("/run/systemd/journal") || h.exists("/run/log/journal") || h.exists("/var/log/journal")) && h.hasCmd("journalctl"):
			c.SSH.AuthLog = "journald"
		}
	case "journal", "journald":
		c.SSH.AuthLog = "journald"
	default:
		c.SSH.AuthLog = v
	}
	c.SSH.KnownKeysFile = relativeTo(baseDir, e.getOr("SSH_KNOWN_KEYS", "known_keys.txt"))

	// auditd.
	if v := e.get("AUDITD_LOG"); v != "" {
		c.Audit.Log = v
	}
	for sev, key := range map[string]string{"critical": "AUDITD_CRITICAL_KEYS", "warn": "AUDITD_WARN_KEYS", "info": "AUDITD_INFO_KEYS", "ignore": "AUDITD_IGNORE_KEYS"} {
		for _, k := range e.list(key) {
			c.Audit.KeySeverity[k] = sev
		}
	}
	c.Audit.WebUsers = webUsers
	c.Audit.Allow = c.Process.Allow
	c.Audit.Suspicious = c.Process.Suspicious

	// CrowdSec dan Vault.
	if v := e.get("CROWDSEC_LAPI_URL"); v != "" {
		c.CrowdSec.LAPI = v
	}
	c.CrowdSec.APIKey = e.get("CROWDSEC_API_KEY")
	if v, ok := e["CROWDSEC_IGNORE_ORIGINS"]; ok {
		c.CrowdSec.IgnoreOrigins = splitList(v)
	}
	switch v := strings.ToLower(e.getOr("CROWDSEC_ALERT_DETAILS", "off")); v {
	case "on", "yes", "true", "1":
		c.CrowdSec.AlertDetails = true
	case "off", "no", "false", "0", "":
	default:
		return fmt.Errorf("CROWDSEC_ALERT_DETAILS must be on or off, got %q", v)
	}
	c.Vault.Addr = e.get("VAULT_ADDR")

	// Sumber aktif.
	available := map[string]bool{
		"ssh":         c.SSH.AuthLog == "journald" || h.exists(c.SSH.AuthLog),
		"persistence": true,
		"process":     h.exists("/proc/1"),
		"listen":      h.exists("/proc/net/tcp"),
		"weblog":      h.any(c.WebLog.Globs...),
		"applog":      len(c.AppLog.Globs) > 0 && h.any(c.AppLog.Globs...),
		"auditd":      h.exists(c.Audit.Log),
		"crowdsec":    c.CrowdSec.APIKey != "",
		"vault":       c.Vault.Addr != "",
	}
	sources, err := resolveList("SENTINEL_SOURCES", e.getOr("SENTINEL_SOURCES", "auto"), SourceNames, func() []string {
		var out []string
		for _, s := range SourceNames {
			if available[s] {
				out = append(out, s)
			}
		}
		return out
	})
	if err != nil {
		return err
	}
	cfg.Sources = sources
	for _, s := range sources {
		if !available[s] {
			cfg.warn("sumber %s diaktifkan tetapi prasyaratnya tidak ditemukan di host", s)
		}
	}
	on := func(name string) bool { return contains(sources, name) }
	c.SSH.Enabled, c.Persistence.Enabled, c.Process.Enabled = on("ssh"), on("persistence"), on("process")
	c.Listen.Enabled, c.WebLog.Enabled, c.AppLog.Enabled = on("listen"), on("weblog"), on("applog")
	c.Audit.Enabled, c.CrowdSec.Enabled, c.Vault.Enabled = on("auditd"), on("crowdsec"), on("vault")

	// Aturan.
	for rule, sev := range modeRules(e.get("SENTINEL_MODE")) {
		cfg.Rules.Severity[rule] = sev
	}
	var fileRules map[string]RuleSetting
	if cfg.Path != "" {
		cfg.Rules.File = filepath.Join(baseDir, RulesName)
		parsed, err := ParseRules(cfg.Rules.File)
		switch {
		case err == nil:
			fileRules = parsed
		case !os.IsNotExist(err):
			return err
		}
	}
	applyRules(&cfg.Rules, fileRules)
	for _, item := range e.list("SENTINEL_RULES") {
		rule, sev, ok := strings.Cut(item, "=")
		rule, sev = strings.TrimSpace(rule), strings.ToLower(strings.TrimSpace(sev))
		if !ok || rule == "" || (sev != "off" && !severities[sev]) {
			return fmt.Errorf("SENTINEL_RULES item %q must be rule=info|warn|critical|off", Clip(item, 60))
		}
		cfg.Rules.Severity[rule] = sev
	}

	// Saluran dan rute.
	if email, err := e.EmailConfig(); err != nil {
		return fmt.Errorf("email: %w", err)
	} else if email != nil {
		cfg.Notify.Channels = append(cfg.Notify.Channels, "email")
	}
	if _, _, ok, err := e.Telegram(); err != nil {
		return fmt.Errorf("telegram: %w", err)
	} else if ok {
		cfg.Notify.Channels = append(cfg.Notify.Channels, "telegram")
	}
	mode, err := parseMode(e.get("SENTINEL_MODE"))
	if err != nil {
		return err
	}
	cfg.Mode = mode.Name
	cfg.Notify.Cooldown, cfg.Notify.WarnDelay = mode.Cooldown, mode.WarnDelay
	cfg.Notify.Routes = map[string]Route{}
	for sev, def := range map[string]string{"critical": "all", "warn": mode.RouteWarn, "info": "digest"} {
		key := "SENTINEL_ROUTE_" + strings.ToUpper(sev)
		route, err := parseRoute(key, e.getOr(key, def), cfg.Notify.Channels)
		if err != nil {
			return err
		}
		cfg.Notify.Routes[sev] = route
	}
	if cfg.Notify.Cooldown, err = e.durationOr("SENTINEL_COOLDOWN", cfg.Notify.Cooldown); err != nil {
		return err
	}
	if cfg.Notify.WarnDelay, err = e.durationOr("SENTINEL_WARN_DELAY", cfg.Notify.WarnDelay); err != nil {
		return err
	}
	if cfg.Notify.DeadmanEvery, err = e.durationOr("SENTINEL_DEADMAN_EVERY", cfg.Notify.DeadmanEvery); err != nil {
		return err
	}
	switch at := strings.ToLower(e.getOr("SENTINEL_DIGEST_AT", "07:00")); at {
	case "off", "none", "-":
		cfg.Notify.DigestHour = -1
	default:
		t, err := time.Parse("15:04", at)
		if err != nil {
			return errors.New("SENTINEL_DIGEST_AT must be HH:MM or off")
		}
		cfg.Notify.DigestHour, cfg.Notify.DigestMinute = t.Hour(), t.Minute()
	}

	cfg.Webhook.URL = e.get("WEBHOOK_URL")
	cfg.Webhook.token = e["WEBHOOK_TOKEN"]
	return nil
}

func (cfg Config) validate() error {
	switch {
	case strings.TrimSpace(cfg.StateDir) == "":
		return errors.New("SENTINEL_STATE_DIR must not be empty")
	case len(cfg.HostLabel) > 64:
		return errors.New("SENTINEL_HOST_LABEL must be at most 64 characters")
	case cfg.Notify.Cooldown < 0:
		return errors.New("SENTINEL_COOLDOWN must not be negative")
	case cfg.Notify.WarnDelay < 0 || cfg.Notify.WarnDelay > time.Hour:
		return errors.New("SENTINEL_WARN_DELAY must be between 0 and 1h")
	case cfg.Notify.DeadmanEvery < 10*time.Second:
		return errors.New("SENTINEL_DEADMAN_EVERY must be at least 10s")
	case cfg.Collectors.WebLog.ScanThreshold < 1 || cfg.Collectors.WebLog.EnumThreshold < 1:
		return errors.New("WEBLOG thresholds must be positive")
	}
	if cfg.Webhook.Enabled() {
		endpoint, err := url.Parse(cfg.Webhook.URL)
		if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil ||
			endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
			return errors.New("WEBHOOK_URL must be an absolute HTTPS URL without credentials, a query, or a fragment")
		}
		if _, err := cfg.Webhook.ReadBearerToken(); err != nil {
			return err
		}
	}
	for _, w := range cfg.Collectors.Persistence.Watch {
		if strings.TrimSpace(w.Glob) == "" || !severities[w.Severity] {
			return errors.New("watch entries need a glob and severity info/warn/critical")
		}
		if _, err := filepath.Match(w.Glob, ""); err != nil {
			return fmt.Errorf("watch glob %q is invalid", Clip(w.Glob, 80))
		}
	}
	c := cfg.Collectors
	for key, list := range map[string][]string{
		"persistence ioc": c.Persistence.IOC, "WEB_EXEC_ALLOW": c.Process.Allow,
		"IOC_WEB_PATHS": c.WebLog.IOC, "php allow": c.WebLog.PHPAllow,
		"sensitive paths": c.WebLog.SensitiveOK, "WEBLOG_ADMIN_PATHS": c.WebLog.AdminAction,
		"applog rce": c.AppLog.RCE,
	} {
		if _, err := CompileAll(list); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	for k, sev := range c.Audit.KeySeverity {
		if !severities[sev] && sev != "ignore" && sev != "exec" {
			return fmt.Errorf("audit key %q has invalid severity", Clip(k, 40))
		}
	}
	if c.CrowdSec.Enabled {
		if u, err := url.Parse(c.CrowdSec.LAPI); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return errors.New("CROWDSEC_LAPI_URL must be an http(s) URL")
		}
		if c.CrowdSec.APIKey == "" {
			return errors.New("CROWDSEC_API_KEY is required when the crowdsec source is enabled")
		}
	}
	if c.Vault.Enabled {
		if u, err := url.Parse(c.Vault.Addr); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("VAULT_ADDR must be an http(s) URL")
		}
	}
	return nil
}

// parseRoute mengubah "all", "telegram,email", "digest", atau "off".
func parseRoute(key, raw string, channels []string) (Route, error) {
	var r Route
	for _, item := range splitList(strings.ToLower(raw)) {
		switch item {
		case "all":
			r.Channels = append(r.Channels, channels...)
		case "digest":
			r.Digest = true
		case "off", "none":
		default:
			if !contains(channels, item) {
				return Route{}, fmt.Errorf("%s names channel %q that is not configured (fill TELEGRAM_* or SMTP_*)", key, Clip(item, 20))
			}
			r.Channels = append(r.Channels, item)
		}
	}
	r.Channels = dedupe(r.Channels)
	return r, nil
}

// resolveList memproses "auto", daftar nama, serta "+nama"/"-nama".
func resolveList(key, raw string, valid []string, auto func() []string) ([]string, error) {
	var out []string
	for _, item := range splitList(strings.ToLower(raw)) {
		switch {
		case item == "auto":
			out = append(out, auto()...)
		case strings.HasPrefix(item, "-"):
			name := strings.TrimPrefix(item, "-")
			kept := out[:0]
			for _, o := range out {
				if o != name {
					kept = append(kept, o)
				}
			}
			out = kept
		default:
			name := strings.TrimPrefix(item, "+")
			if !contains(valid, name) {
				return nil, fmt.Errorf("%s: unknown name %q (valid: %s)", key, Clip(name, 30), strings.Join(valid, ","))
			}
			out = append(out, name)
		}
	}
	// Urutan stabil sesuai daftar valid.
	sorted := make([]string, 0, len(out))
	for _, v := range valid {
		if contains(out, v) {
			sorted = append(sorted, v)
		}
	}
	return sorted, nil
}

// pathWildcards mengizinkan query string setelah pola path.
func pathWildcards(patterns []string) []string {
	out := wildcardsToRegexps(patterns)
	for i, re := range out {
		out[i] = strings.TrimSuffix(re, "$") + `(\?.*)?$`
	}
	return out
}

func matchesAnyWildcard(patterns []string, s string) bool {
	for _, p := range patterns {
		if regexp.MustCompile(WildcardToRegexp(p)).MatchString(s) {
			return true
		}
	}
	return false
}

func relativeTo(dir, path string) string {
	if path == "" || filepath.IsAbs(path) || strings.HasPrefix(path, "/") {
		return path
	}
	return filepath.Join(dir, path)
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

// Clip memotong string untuk pesan error.
func Clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func splitList(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func dedupe(list []string) []string {
	var out []string
	for _, v := range list {
		if !contains(out, v) {
			out = append(out, v)
		}
	}
	return out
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

func (e Env) getOr(key, def string) string {
	if v := e.get(key); v != "" {
		return v
	}
	return def
}

func (e Env) list(key string) []string { return splitList(e.get(key)) }

func (e Env) intOr(key string, def int) (int, error) {
	v := e.get(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be a whole number", key)
	}
	return n, nil
}

func (e Env) durationOr(key string, def time.Duration) (time.Duration, error) {
	v := e.get(key)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be a duration such as 30s, 5m or 1h", key)
	}
	return d, nil
}
