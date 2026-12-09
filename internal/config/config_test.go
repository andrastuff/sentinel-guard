package config

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func writeFixture(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func touch(t *testing.T, root string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		full := filepath.Join(root, filepath.FromSlash(p))
		if strings.HasSuffix(p, "/") {
			if err := os.MkdirAll(full, 0755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

// fakeHost membuat host Laravel + nginx + PHP-FPM tiruan.
func fakeHost(t *testing.T) Host {
	t.Helper()
	root := t.TempDir()
	touch(t, root,
		"/etc/nginx/nginx.conf", "/etc/php/8.2/fpm/", "/var/www/app/artisan",
		"/var/www/app/storage/logs/laravel.log", "/var/log/nginx/app.access.log", "/var/log/auth.log",
		"/var/log/audit/audit.log",
	)
	if err := os.WriteFile(filepath.Join(root, "etc", "passwd"), []byte("root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return Host{
		Root:     root,
		Hostname: func() (string, error) { return "web-01", nil },
		Addrs:    func() ([]string, error) { return []string{"127.0.0.1", "192.0.2.10"}, nil },
	}
}

func noEnv(string) (string, bool) { return "", false }

func load(t *testing.T, h Host, body string) (Config, error) {
	t.Helper()
	return LoadWith(writeFixture(t, "sentinel.conf", body), h, noEnv)
}

func TestAutoDetectsStackAndSources(t *testing.T) {
	h := fakeHost(t)
	cfg, err := load(t, h, "TELEGRAM_BOT_TOKEN=123456:ABC-def\nTELEGRAM_CHAT_ID=-100123\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Profiles, ","); got != "linux,nginx,php,laravel" {
		t.Fatalf("profiles %s", got)
	}
	if got := strings.Join(cfg.Sources, ","); got != "ssh,persistence,weblog,applog,auditd" {
		t.Fatalf("sources %s", got)
	}
	c := cfg.Collectors
	if strings.Join(c.Process.WatchUsers, ",") != "www-data" || !c.WebLog.PHPExec || cfg.HostLabel != "web-01" {
		t.Fatalf("web users %v php %v host %s", c.Process.WatchUsers, c.WebLog.PHPExec, cfg.HostLabel)
	}
	if !hasWatch(c.Persistence.Watch, "/var/www/app/public/*.php", "critical") ||
		strings.Join(c.AppLog.Globs, ",") != "/var/www/app/storage/logs/laravel*.log" {
		t.Fatalf("laravel paths not derived: %+v %v", c.Persistence.Watch, c.AppLog.Globs)
	}
	if !matchAnyRe(t, c.Process.Allow, "/usr/bin/php8.2 /var/www/app/artisan schedule:run") ||
		matchAnyRe(t, c.Process.Allow, "bash -c id") {
		t.Fatal("exec allow list wrong")
	}
	if strings.Join(c.WebLog.TrustedIPs, ",") != "127.0.0.1,::1,192.0.2.10" {
		t.Fatalf("trusted %v", c.WebLog.TrustedIPs)
	}
	r := cfg.Notify.Routes
	if strings.Join(r["critical"].Channels, ",") != "telegram" || !r["info"].Digest || len(r["info"].Channels) != 0 {
		t.Fatalf("routes %+v", r)
	}
	if cfg.Notify.DigestHour != 7 || cfg.Notify.WarnDelay != 5*time.Minute {
		t.Fatalf("notify %+v", cfg.Notify)
	}
	if want := filepath.Join(filepath.Dir(cfg.Path), "known_keys.txt"); c.SSH.KnownKeysFile != want {
		t.Fatalf("known keys %s", c.SSH.KnownKeysFile)
	}
}

func TestExplicitSettings(t *testing.T) {
	h := fakeHost(t)
	secret := writeFixture(t, "smtp.pass", "s3cret\n")
	cfg, err := load(t, h, strings.Join([]string{
		"SENTINEL_PROFILES=auto,-php,node",
		"SENTINEL_SOURCES=auto,-applog",
		"SENTINEL_TZ=Asia/Jakarta",
		"SENTINEL_DIGEST_AT=off",
		"SENTINEL_RULES=ssh.login.known=warn,web.scan=off",
		"SMTP_HOST=smtp.example.test", "SMTP_FROM=a@example.test", "SMTP_TO=b@example.test",
		"SMTP_USERNAME=u", "SMTP_PASSWORD_FILE=" + secret,
		"SENTINEL_ROUTE_WARN=email,digest",
		"WATCH_IGNORE=/etc/pam.d/*",
		"WATCH_CRITICAL=/opt/app/config.yml",
		"IOC_WEB_PATHS=*/artx*.php",
		"WEB_EXEC_ALLOW=node /srv/worker.js*",
		"TYPO_KEY=1",
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.Profiles, ",") != "linux,nginx,laravel,node" || cfg.Collectors.WebLog.PHPExec {
		t.Fatalf("profiles %v", cfg.Profiles)
	}
	if cfg.Collectors.AppLog.Enabled || !cfg.Collectors.WebLog.Enabled {
		t.Fatal("source toggles ignored")
	}
	if cfg.Location.String() != "Asia/Jakarta" || cfg.Notify.DigestHour != -1 || cfg.Rules.Severity["web.scan"] != "off" {
		t.Fatalf("cfg %+v", cfg.Notify)
	}
	if cfg.Env["SMTP_PASSWORD"] != "s3cret" {
		t.Fatal("secret file not read")
	}
	if w := cfg.Notify.Routes["warn"]; strings.Join(w.Channels, ",") != "email" || !w.Digest {
		t.Fatalf("warn route %+v", w)
	}
	if hasWatch(cfg.Collectors.Persistence.Watch, "/etc/pam.d/*", "warn") || !hasWatch(cfg.Collectors.Persistence.Watch, "/opt/app/config.yml", "critical") {
		t.Fatal("watch overrides ignored")
	}
	if !matchAnyRe(t, cfg.Collectors.WebLog.IOC, "/artx6c5.php?x=1") || !matchAnyRe(t, cfg.Collectors.Process.Allow, "node /srv/worker.js --q") {
		t.Fatal("wildcards not applied")
	}
	if len(cfg.Warnings) != 1 || !strings.Contains(cfg.Warnings[0], "TYPO_KEY") {
		t.Fatalf("warnings %v", cfg.Warnings)
	}
}

func TestEnvironmentOverridesFile(t *testing.T) {
	h := fakeHost(t)
	lookup := func(k string) (string, bool) {
		if k == "SENTINEL_HOST_LABEL" {
			return "from-env", true
		}
		return "", false
	}
	cfg, err := LoadWith(writeFixture(t, "sentinel.conf", "SENTINEL_HOST_LABEL=from-file\n"), h, lookup)
	if err != nil || cfg.HostLabel != "from-env" {
		t.Fatalf("%v %s", err, cfg.HostLabel)
	}
}

func TestRejectInvalidConfiguration(t *testing.T) {
	h := fakeHost(t)
	for body, want := range map[string]string{
		"SENTINEL_ROUTE_CRITICAL=telegram":                             "not configured",
		"SENTINEL_PROFILES=auto,cobol":                                 "unknown name",
		"SENTINEL_RULES=web.scan=loud":                                 "SENTINEL_RULES",
		"SENTINEL_DIGEST_AT=7pm":                                       "HH:MM",
		"SENTINEL_COOLDOWN=lama":                                       "duration",
		"SENTINEL_TZ=Mars/Olympus":                                     "time zone",
		"SENTINEL_SOURCES=crowdsec":                                    "CROWDSEC_API_KEY",
		"WEBHOOK_URL=http://receiver.example.test\nWEBHOOK_TOKEN=abc":  "HTTPS",
		"WEBHOOK_URL=https://receiver.example.test\nWEBHOOK_TOKEN=a b": "bearer token",
	} {
		_, err := load(t, h, body)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want %q, got %v", body, want, err)
		}
		if err != nil && strings.Contains(err.Error(), "a b") {
			t.Errorf("token leaked: %v", err)
		}
	}
}

func TestEmptyHostStillLoads(t *testing.T) {
	cfg, err := LoadWith("", Host{Root: t.TempDir()}, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.Sources, ",") != "persistence" || strings.Join(cfg.Profiles, ",") != "linux" {
		t.Fatalf("sources %v profiles %v", cfg.Sources, cfg.Profiles)
	}
	if len(cfg.Notify.Channels) != 0 || cfg.Notify.Routes["critical"].Digest {
		t.Fatalf("routes %+v", cfg.Notify.Routes)
	}
}

func TestEveryKeyDocumentedOnce(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range Keys {
		if seen[k.Name] || k.Group == "" {
			t.Fatalf("key %s duplicated or without group", k.Name)
		}
		seen[k.Name] = true
	}
	if !KnownKey("SMTP_PASSWORD_FILE") || KnownKey("SMTP_HOST_FILE") {
		t.Fatal("_FILE only allowed for secrets")
	}
}

func hasWatch(list []Watch, glob, sev string) bool {
	for _, w := range list {
		if w.Glob == glob && w.Severity == sev {
			return true
		}
	}
	return false
}

func matchAnyRe(t *testing.T, patterns []string, s string) bool {
	t.Helper()
	for _, p := range patterns {
		if regexp.MustCompile(p).MatchString(s) {
			return true
		}
	}
	return false
}

func TestMissingSecretFileWarnsInsteadOfFailing(t *testing.T) {
	cfg, err := load(t, fakeHost(t), "SMTP_HOST=smtp.example.test\nSMTP_FROM=a@example.test\nSMTP_TO=b@example.test\nSMTP_USERNAME=u\nSMTP_PASSWORD_FILE=belum-ada\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Env["SMTP_PASSWORD"] != "" || len(cfg.Warnings) != 1 || !strings.Contains(cfg.Warnings[0], "SMTP_PASSWORD_FILE") {
		t.Fatalf("warnings %v", cfg.Warnings)
	}
}

func TestEmailTemplateWithOnlyHostIsOff(t *testing.T) {
	cfg, err := load(t, fakeHost(t), "SMTP_HOST=smtp.gmail.com\nSMTP_TLS=starttls\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Notify.Channels) != 0 {
		t.Fatalf("channels %v", cfg.Notify.Channels)
	}
}

func TestModes(t *testing.T) {
	low, err := load(t, fakeHost(t), "SENTINEL_MODE=low\nTELEGRAM_BOT_TOKEN=t\nTELEGRAM_CHAT_ID=1\n")
	if err != nil {
		t.Fatal(err)
	}
	if r := low.Notify.Routes["warn"]; len(r.Channels) != 0 || !r.Digest || low.Notify.Cooldown != time.Hour {
		t.Fatalf("low %+v %s", r, low.Notify.Cooldown)
	}
	def, err := load(t, fakeHost(t), "TELEGRAM_BOT_TOKEN=t\nTELEGRAM_CHAT_ID=1\n")
	if err != nil {
		t.Fatal(err)
	}
	if def.Mode != "medium" || def.Notify.WarnDelay != 5*time.Minute || len(def.Notify.Routes["warn"].Channels) != 1 {
		t.Fatalf("medium %+v", def.Notify)
	}
	high, err := load(t, fakeHost(t), "SENTINEL_MODE=high\nSENTINEL_COOLDOWN=10m\nSENTINEL_RULES=ssh.login.known=info\n")
	if err != nil {
		t.Fatal(err)
	}
	if high.Notify.Cooldown != 10*time.Minute || high.Notify.WarnDelay != time.Minute || high.Rules.Severity["ssh.login.known"] != "info" {
		t.Fatalf("explicit values must win over mode: %+v %v", high.Notify, high.Rules.Severity)
	}
	if _, err := load(t, fakeHost(t), "SENTINEL_MODE=extreme\n"); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

func TestRulesConf(t *testing.T) {
	h := fakeHost(t)
	dir := t.TempDir()
	conf := filepath.Join(dir, "sentinel.conf")
	if err := os.WriteFile(conf, []byte("TELEGRAM_BOT_TOKEN=t\nTELEGRAM_CHAT_ID=1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// bawaan tanpa rules.conf: web.admin_action realtime, login SSH tim masuk ringkasan harian
	cfg, err := LoadWith(conf, h, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Rules.Realtime["web.admin_action"] || cfg.Rules.Realtime["ssh.login.known"] || len(cfg.Rules.Severity) != 0 {
		t.Fatalf("defaults: %v %v", cfg.Rules.Realtime, cfg.Rules.Severity)
	}
	// render, lalu pengguna mematikan web.scan, menaikkan network.listen_new, mematikan realtime admin, dan menyalakan realtime login
	text := RenderRules(nil)
	text = strings.Replace(text, "\nweb.scan ", "\n#web.scan ", 1)
	text = regexp.MustCompile(`(?m)^network\.listen_new\s+warn$`).ReplaceAllString(text, "network.listen_new critical")
	text = regexp.MustCompile(`(?m)^(web\.admin_action\s+auto)\s+realtime$`).ReplaceAllString(text, "$1")
	text = regexp.MustCompile(`(?m)^(ssh\.login\.known\s+info)$`).ReplaceAllString(text, "$1  realtime")
	if err := os.WriteFile(filepath.Join(dir, RulesName), []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadWith(conf, h, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Rules.Severity
	if s["web.scan"] != "off" || s["network.listen_new"] != "critical" || cfg.Rules.Realtime["web.admin_action"] || !cfg.Rules.Realtime["ssh.login.known"] {
		t.Fatalf("rules.conf not applied: %v %v", s, cfg.Rules.Realtime)
	}
	if _, set := s["web.sensitive_ok"]; set {
		t.Fatal("unchanged/auto rules must not become overrides (keeps internal-IP demotion)")
	}
	// pilihan pengguna bertahan saat file dibuat ulang
	parsed, err := ParseRules(filepath.Join(dir, RulesName))
	if err != nil {
		t.Fatal(err)
	}
	again := RenderRules(parsed)
	path2 := filepath.Join(t.TempDir(), RulesName)
	if err := os.WriteFile(path2, []byte(again), 0600); err != nil {
		t.Fatal(err)
	}
	reparsed, err := ParseRules(path2)
	if err != nil || !reflect.DeepEqual(parsed, reparsed) || RenderRules(reparsed) != again {
		t.Fatal("re-render must keep user choices and be stable")
	}
	if err := os.WriteFile(filepath.Join(dir, RulesName), []byte("web.scan loud\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWith(conf, h, noEnv); err == nil {
		t.Fatal("invalid rules.conf must be rejected")
	}
}

func TestLegacyPathDiffers(t *testing.T) {
	if LegacyPath == DefaultPath || !strings.HasSuffix(LegacyPath, "/sentinel.env") {
		t.Fatalf("LegacyPath = %q, DefaultPath = %q", LegacyPath, DefaultPath)
	}
}

func TestSSHAutoSelectsJournaldWithoutRsyslog(t *testing.T) {
	root := t.TempDir()
	touch(t, root, "/run/systemd/journal/")
	h := Host{
		Root:     root,
		Hostname: func() (string, error) { return "minimal-01", nil },
		Addrs:    func() ([]string, error) { return []string{"127.0.0.1"}, nil },
		HasCmd:   func(name string) bool { return name == "journalctl" },
	}
	cfg, err := load(t, h, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Collectors.SSH.AuthLog != "journald" || !cfg.Collectors.SSH.Enabled {
		t.Fatalf("expected ssh source journald enabled on host without rsyslog, got AuthLog=%q Enabled=%v Sources=%v",
			cfg.Collectors.SSH.AuthLog, cfg.Collectors.SSH.Enabled, cfg.Sources)
	}
}

func TestDetectCloudPublicIPs(t *testing.T) {
	// 1. Jika NIC lokal sudah punya IP publik, metadata tidak boleh dipanggil.
	called := false
	got := appendCloudPublicIPsIfNAT([]string{"127.0.0.1", "203.0.113.10"}, func() []string {
		called = true
		return []string{"198.51.100.2"}
	})
	if called {
		t.Fatal("metadata detector should not run when host already has a public NIC IP")
	}
	if !reflect.DeepEqual(got, []string{"127.0.0.1", "203.0.113.10"}) {
		t.Fatalf("unexpected ips: %v", got)
	}

	// 2. Simulasi Alibaba (plain GET), AWS (IMDSv2 token), respon invalid (HTML/private IP), dan timeout.
	aliSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.55\n"))
	}))
	defer aliSrv.Close()

	awsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/latest/api/token" {
			if r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
				http.Error(w, "missing ttl", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte("tok-123"))
			return
		}
		if r.Header.Get("X-aws-ec2-metadata-token") != "tok-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("198.51.100.42"))
	}))
	defer awsSrv.Close()

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/private" {
			_, _ = w.Write([]byte("10.0.0.12"))
			return
		}
		_, _ = w.Write([]byte("<html>404</html>"))
	}))
	defer badSrv.Close()

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(400 * time.Millisecond)
		_, _ = w.Write([]byte("203.0.113.99"))
	}))
	defer slowSrv.Close()

	detected := detectCloudPublicIPs(context.Background(), []cloudMetaEndpoint{
		{url: aliSrv.URL + "/latest/meta-data/eipv4"},
		{url: awsSrv.URL + "/latest/meta-data/public-ipv4", imdsTokenURL: awsSrv.URL + "/latest/api/token"},
		{url: badSrv.URL + "/private"},
		{url: badSrv.URL + "/html"},
		{url: slowSrv.URL + "/slow"},
	}, 150*time.Millisecond)

	want := []string{"198.51.100.42", "203.0.113.55"}
	if !reflect.DeepEqual(detected, want) {
		t.Fatalf("got detected %v, want %v", detected, want)
	}

	merged := appendCloudPublicIPsIfNAT([]string{"127.0.0.1", "10.0.0.12"}, func() []string {
		return detected
	})
	wantMerged := []string{"127.0.0.1", "10.0.0.12", "198.51.100.42", "203.0.113.55"}
	if !reflect.DeepEqual(merged, wantMerged) {
		t.Fatalf("got merged %v, want %v", merged, wantMerged)
	}
}

func TestCrowdSecAlertDetailsIsOptIn(t *testing.T) {
	def, err := load(t, fakeHost(t), "")
	if err != nil {
		t.Fatal(err)
	}
	if def.Collectors.CrowdSec.AlertDetails {
		t.Fatal("alert details must be off by default (needs write-capable machine credentials)")
	}
	on, err := load(t, fakeHost(t), "CROWDSEC_ALERT_DETAILS=on\n")
	if err != nil {
		t.Fatal(err)
	}
	if !on.Collectors.CrowdSec.AlertDetails {
		t.Fatal("CROWDSEC_ALERT_DETAILS=on not applied")
	}
	if _, err := load(t, fakeHost(t), "CROWDSEC_ALERT_DETAILS=maybe\n"); err == nil {
		t.Fatal("invalid value accepted")
	}
}

func TestLaravelProfileAllowsSttyShellProbeOnlyStrictly(t *testing.T) {
	allow, err := CompileAll(wildcardsToRegexps(profiles["laravel"].ExecAllow))
	if err != nil {
		t.Fatal(err)
	}
	matches := func(cmd string) bool {
		for _, re := range allow {
			if re.MatchString(cmd) {
				return true
			}
		}
		return false
	}
	for _, safe := range []string{"stty", "stty -a", "sh -c stty 2> /dev/null", "/bin/sh -c stty 2>/dev/null", "/usr/bin/dash -c stty 2> /dev/null"} {
		if !matches(safe) {
			t.Fatalf("laravel ExecAllow must match %q", safe)
		}
	}
	for _, bad := range []string{"sh -c id", "sh -c stty && curl http://evil", "sh -c stty -F /dev/tty"} {
		if matches(bad) {
			t.Fatalf("laravel ExecAllow must reject %q", bad)
		}
	}
}
