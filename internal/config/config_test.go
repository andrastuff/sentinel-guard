package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validTOML = `[webhook]
url = "https://receiver.example.test/api/security/v1/events"
token_file = "ingest.token"
`

func writeFixture(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadDefaultsAndRelativeToken(t *testing.T) {
	path := writeFixture(t, "sentinel.toml", validTOML)
	tokenPath := filepath.Join(filepath.Dir(path), "ingest.token")
	if err := os.WriteFile(tokenPath, []byte("example-token\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HeartbeatEvery != 30*time.Second || cfg.Spool.MaxAge != 72*time.Hour || cfg.Spool.MaxBytes != 256*1024*1024 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if token, err := cfg.Webhook.ReadBearerToken(); err != nil || token != "example-token" {
		t.Fatalf("failed reading relative token file: %v", err)
	}
}

func TestLoadOverrides(t *testing.T) {
	path := writeFixture(t, "sentinel.toml", `
state_dir = "/srv/sentinel"
heartbeat_every = "45s"
[spool]
max_age = "24h"
max_bytes = 4096
`+validTOML+`timeout = "3s"`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StateDir != "/srv/sentinel" || cfg.HeartbeatEvery != 45*time.Second || cfg.Spool.MaxAge != 24*time.Hour ||
		cfg.Spool.MaxBytes != 4096 || cfg.Webhook.Timeout != 3*time.Second {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestRejectInvalidConfiguration(t *testing.T) {
	for _, tc := range []struct{ name, body, message string }{
		{"unknown key", validTOML + "timeuot = '10s'", "unknown configuration key"},
		{"invalid duration", `heartbeat_every = "bad-value"` + "\n" + validTOML, "invalid TOML"},
		{"nonpositive duration", "heartbeat_every = '0s'\n" + validTOML, "heartbeat_every"},
		{"invalid spool limit", "[spool]\nmax_bytes = 0\n" + validTOML, "spool.max_bytes"},
		{"http endpoint", strings.Replace(validTOML, "https:", "http:", 1), "HTTPS URL"},
		{"embedded credential", strings.Replace(validTOML, "receiver.", "user:secret@receiver.", 1), "HTTPS URL"},
		{"oversize", strings.Repeat("#", maxConfigSize+1), "file exceeds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeFixture(t, "sentinel.toml", tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.message) || strings.Contains(err.Error(), "user:secret") {
				t.Fatalf("expected %q without credentials, got %v", tc.message, err)
			}
		})
	}
}

func TestRejectInvalidBearerTokenWithoutLeakingIt(t *testing.T) {
	const invalid = "first-token\nsecond-token"
	webhook := Webhook{TokenFile: writeFixture(t, "ingest.token", invalid)}
	if token, err := webhook.ReadBearerToken(); token != "" || err == nil || strings.Contains(err.Error(), "first-token") {
		t.Fatal("expected rejection without exposing the token")
	}
}
