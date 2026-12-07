package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadEnvAndEmail(t *testing.T) {
	path := writeFixture(t, "sentinel.env", `# komentar
export SMTP_HOST=smtp.example.test
SMTP_PORT="465"
SMTP_TLS=tls
SMTP_USERNAME=alert@example.test
SMTP_PASSWORD='p@ss #word'
SMTP_FROM=Sentinel <alert@example.test>
SMTP_TO=a@example.test, b@example.test
TELEGRAM_BOT_TOKEN=123456:ABC-def
TELEGRAM_CHAT_ID=-100123
DEADMAN_URL=https://hc-ping.com/uuid # inline comment
`)
	env, err := LoadEnv(path)
	if err != nil {
		t.Fatal(err)
	}
	email, err := env.EmailConfig()
	if err != nil || email.Port != 465 || email.Password != "p@ss #word" || len(email.To) != 2 {
		t.Fatalf("email %+v %v", email, err)
	}
	if _, _, ok, err := env.Telegram(); !ok || err != nil {
		t.Fatalf("telegram %v %v", ok, err)
	}
	if u, err := env.DeadmanURL(); err != nil || u != "https://hc-ping.com/uuid" {
		t.Fatalf("deadman %q %v", u, err)
	}
}

func TestEnvValidationDoesNotLeakSecrets(t *testing.T) {
	for _, tc := range []struct{ body, msg string }{
		{"SMTP_HOST=x\nSMTP_FROM=a@b.c\nSMTP_TO=c@d.e\nSMTP_USERNAME=u\nSMTP_PASSWORD=supersecret\nSMTP_TLS=none", "requires SMTP_TLS"},
		{"SMTP_HOST=x\nSMTP_FROM=a@b.c", "SMTP_TO"},
		{"SMTP_HOST=x\nSMTP_FROM=a@b.c\nSMTP_TO=c@d.e\nSMTP_PASSWORD=supersecret", "set together"},
		{"TELEGRAM_BOT_TOKEN=supersecret", "set together"},
		{"DEADMAN_URL=http://supersecret.example", "HTTPS"},
	} {
		env, err := LoadEnv(writeFixture(t, "x.env", tc.body))
		if err != nil {
			t.Fatal(err)
		}
		_, e1 := env.EmailConfig()
		_, _, _, e2 := env.Telegram()
		_, e3 := env.DeadmanURL()
		var got string
		for _, e := range []error{e1, e2, e3} {
			if e != nil {
				got += e.Error() + ";"
			}
		}
		if !strings.Contains(got, tc.msg) || strings.Contains(got, "supersecret") {
			t.Errorf("want %q without secret, got %q", tc.msg, got)
		}
	}
}

func TestWebhookOptionalAndEnvFileRelative(t *testing.T) {
	path := writeFixture(t, "sentinel.toml", "host_label = \"web-01\"\nenv_file = \"sentinel.env\"\n[notify]\nmin_severity = \"critical\"\n")
	if err := writeEnv(path, "SMTP_HOST=smtp.example.test\nSMTP_FROM=a@b.c\nSMTP_TO=c@d.e\n"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Webhook.Enabled() || cfg.Env["SMTP_HOST"] != "smtp.example.test" || cfg.Notify.MinSeverity != "critical" {
		t.Fatalf("cfg %+v", cfg)
	}
	if _, err := Load(writeFixture(t, "bad.toml", "[rules.severity]\n\"ssh.login.known\" = \"loud\"\n")); err == nil {
		t.Fatal("invalid severity override accepted")
	}
	if _, err := Load(writeFixture(t, "bad2.toml", "[collectors.weblog]\nioc = [\"(\"]\n")); err == nil || strings.Contains(err.Error(), "(") {
		t.Fatalf("invalid regex: %v", err)
	}
}

func writeEnv(tomlPath, content string) error {
	return os.WriteFile(filepath.Join(filepath.Dir(tomlPath), "sentinel.env"), []byte(content), 0600)
}
