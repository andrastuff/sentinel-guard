package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sentinelguard "github.com/andrastuff/sentinel-guard"
	"github.com/andrastuff/sentinel-guard/internal/config"
)

func TestSetEnvValueRoundTrip(t *testing.T) {
	base := "# komentar\nSMTP_HOST=\n# SMTP_TO=contoh\nSMTP_TO=lama@example.test\n"
	values := map[string]string{
		"SMTP_HOST":     "smtp.gmail.com",
		"SMTP_PASSWORD": "abcd efgh ijkl mnop",
		"SMTP_FROM":     `Tim "Ops" <a@example.test>`,
		"SMTP_TO":       "a@example.test,b@example.test",
		"WEBLOG_PATHS":  "/var/log/x #1",
	}
	content := base
	for k, v := range values {
		var err error
		if content, err = SetEnvValue(content, k, v); err != nil {
			t.Fatal(k, err)
		}
	}
	if !strings.Contains(content, "# komentar\n") || !strings.Contains(content, "# SMTP_TO=contoh\n") || strings.Contains(content, "lama@") {
		t.Fatalf("comments must stay, old value replaced:\n%s", content)
	}
	path := filepath.Join(t.TempDir(), "sentinel.conf")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	env, err := config.LoadEnv(path)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range values {
		if env[k] != v {
			t.Errorf("%s: want %q got %q", k, v, env[k])
		}
	}
	if _, err := SetEnvValue(content, "SMTP_PASSWORD", "a'b\"c"); err == nil {
		t.Fatal("both quote kinds must be rejected")
	}
	if _, err := SetEnvValue(content, "SMTP_PASSWORD", "a\nb"); err == nil {
		t.Fatal("newline must be rejected")
	}
}

func TestRenderGuide(t *testing.T) {
	cfg, err := config.LoadWith("", config.Host{}, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	cfg.Path = "/etc/sentinel-guard/sentinel.conf"
	g := RenderGuide(cfg, "test", time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC), sentinelguard.Readme)
	for _, want := range []string{"/etc/sentinel-guard/sentinel.conf", "BELUM ADA", "## Instalasi", "git clone",
		"systemctl restart sentinel-guard", "sentinel silence 30m", "sentinel set SMTP_PASSWORD", "sentinel uninstall"} {
		if !strings.Contains(g, want) {
			t.Errorf("guide missing %q", want)
		}
	}
}

func TestKnownKeysAutoTrustAndRemove(t *testing.T) {
	keys := []HostKey{{Fingerprint: "SHA256:aaa", Comment: "dev one", File: "/home/dev/.ssh/authorized_keys"},
		{Fingerprint: "SHA256:bbb", Comment: "x", File: "/root/.ssh/authorized_keys"}}
	path := filepath.Join(t.TempDir(), "known_keys.txt")
	if err := os.WriteFile(path, []byte(RenderKnownKeys(keys, time.Now())), 0600); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "\nSHA256:aaa dev_one (akun dev)\n") {
		t.Fatalf("keys must be trusted (uncommented):\n%s", data)
	}
	if ok, err := RemoveKnownKey(path, "SHA256:bbb"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	data, _ = os.ReadFile(path)
	if strings.Contains(string(data), "SHA256:bbb") || !strings.Contains(string(data), "SHA256:aaa") {
		t.Fatalf("after remove:\n%s", data)
	}
}

func TestRenderEnvKeepsValues(t *testing.T) {
	values := map[string]string{"SMTP_HOST": "smtp.gmail.com", "SMTP_PASSWORD": "a b c", "CROWDSEC_API_KEY_FILE": "cs.key", "OLD_VAR": "x"}
	cfg, err := config.LoadWith("", config.Host{}, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sentinel.conf")
	if err := os.WriteFile(path, []byte(RenderEnv(cfg, values)), 0600); err != nil {
		t.Fatal(err)
	}
	env, err := config.LoadEnv(path)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range values {
		if env[k] != v {
			t.Errorf("%s: want %q got %q", k, v, env[k])
		}
	}
	if env["SENTINEL_MODE"] != "medium" || env["SENTINEL_ROUTE_WARN"] != "" {
		t.Fatalf("defaults: mode %q route %q", env["SENTINEL_MODE"], env["SENTINEL_ROUTE_WARN"])
	}
}
