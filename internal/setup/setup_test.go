package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sentinelguard "github.com/andrastuff/sentinel-guard"
	"github.com/andrastuff/sentinel-guard/internal/collector"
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
	ag := RenderAgentGuide(cfg, "test", time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC), sentinelguard.AgentGuide)
	for _, want := range []string{"/etc/sentinel-guard/sentinel.conf", "sentinel recent -since 24h -json", "sentinel doctor", "skills/sentinel-guard/SKILL.md"} {
		if !strings.Contains(ag, want) {
			t.Errorf("agent guide missing %q", want)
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

func TestStaleKnownKeysWarningPaths(t *testing.T) {
	root := t.TempDir()
	// Key yusril hanya ada di known_keys.txt, sudah dihapus dari /root/.ssh/authorized_keys.
	// Key alice ada di authorized_keys2 milik user home, jadi bukan key usang.
	// Key backup.bak diabaikan karena bukan AuthorizedKeysFile sshd standar.
	aliceKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMvM8Q0n9R3X6X2cJ3Z8uN1y9Y2L0x7T1oK1v8p2z3B9 alice@host"
	backupKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICl3Y3nt8P3+mgu3m1+FzjMy+SQ/PGQ/lsqm5Y4IovDE artxroot"
	for rel, body := range map[string]string{
		"/root/.ssh/authorized_keys":      "# kosong setelah yusril dihapus\n",
		"/root/.ssh/authorized_keys.bak":  backupKey + "\n",
		"/home/alice/.ssh/authorized_keys2": aliceKey + "\n",
	} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}

	knownPath := filepath.Join(root, "known_keys.txt")
	aliceFP, _, ok := collector.FingerprintAuthorizedKey(aliceKey)
	if !ok {
		t.Fatal("failed to fingerprint fixture")
	}
	yusrilFP := "SHA256:YusrilOldRemovedFingerprint1234567890"
	backupFP, _, _ := collector.FingerprintAuthorizedKey(backupKey)
	if err := os.WriteFile(knownPath, []byte(
		yusrilFP+" yusril (akun root)\n"+
			aliceFP+" alice (akun alice)\n"+
			backupFP+" backup_only (akun root)\n",
	), 0600); err != nil {
		t.Fatal(err)
	}

	known, err := collector.LoadKnownKeys(knownPath)
	if err != nil {
		t.Fatal(err)
	}
	paths := SSHAuthorizedKeyPaths(root)
	stale := StaleKnownKeys(paths, known)
	if len(stale) != 2 {
		t.Fatalf("expected 2 stale keys (yusril and backup-only), got %+v (paths=%v)", stale, paths)
	}
	foundYusril := false
	for _, s := range stale {
		if s.Fingerprint == aliceFP {
			t.Fatalf("authorized_keys2 key must not be marked stale")
		}
		if s.Fingerprint == yusrilFP && strings.Contains(s.Label, "yusril") {
			foundYusril = true
		}
	}
	if !foundYusril {
		t.Fatalf("expected yusril stale key in %+v", stale)
	}
	hostFiles := authorizedKeyFilesIn(root)
	for _, f := range hostFiles {
		if strings.HasSuffix(f, ".bak") {
			t.Fatalf("authorizedKeyFilesIn must ignore backup files, got %v", hostFiles)
		}
	}
	if len(hostFiles) != 2 {
		t.Fatalf("expected 2 active authorized_keys files (excluding .bak), got %v", hostFiles)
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
