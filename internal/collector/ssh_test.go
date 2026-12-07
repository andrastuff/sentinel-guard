package collector

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

// Key publik penyerang dari insiden nyata (IOC, bukan rahasia).
const attackerKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICl3Y3nt8P3+mgu3m1+FzjMy+SQ/PGQ/lsqm5Y4IovDE artxroot"

func TestFingerprintMatchesOpenSSH(t *testing.T) {
	fp, comment, ok := FingerprintAuthorizedKey(`from="10.0.0.1" ` + attackerKey)
	if !ok || fp != "SHA256:Nee/TEsm50vQb6bhdGn5P4d957FFhdw7I++P7HK+SX4" || comment != "artxroot" {
		t.Fatalf("got %q %q %v", fp, comment, ok)
	}
	if _, _, ok := FingerprintAuthorizedKey("ssh-ed25519 not-base64!!"); ok {
		t.Fatal("invalid key accepted")
	}
}

func TestParseSSHLogin(t *testing.T) {
	known := KnownKeys{"SHA256:BDJJET25JWmoK7R57JTTXsL4HyGNgzg3ibGaHKUimEw": "alice"}
	prefix := "Dec  6 18:38:47 web-01 sshd[1234]: "
	cases := []struct {
		line, rule string
		sev        event.Severity
	}{
		{prefix + "Accepted publickey for root from 127.0.0.1 port 5555 ssh2: ED25519 SHA256:Nee/TEsm50vQb6bhdGn5P4d957FFhdw7I++P7HK+SX4", "ssh.login.loopback", event.Critical},
		{prefix + "Accepted publickey for root from ::1 port 5555 ssh2: ED25519 SHA256:BDJJET25JWmoK7R57JTTXsL4HyGNgzg3ibGaHKUimEw", "ssh.login.loopback", event.Critical},
		{prefix + "Accepted password for deploy from 192.0.2.4 port 22 ssh2", "ssh.login.password", event.Critical},
		{prefix + "Accepted publickey for root from 198.51.100.1 port 1 ssh2: ED25519 SHA256:xBIDNRpRpbhKUXLfSYK4dMtEJna461koGB2cVAIrRYA", "ssh.login.unknown_key", event.Critical},
		{prefix + "Accepted publickey for root from 203.0.113.38 port 39032 ssh2: ED25519 SHA256:BDJJET25JWmoK7R57JTTXsL4HyGNgzg3ibGaHKUimEw", "ssh.login.known", event.Info},
	}
	for _, tc := range cases {
		o, ok := ParseSSHLogin(tc.line, known)
		if !ok || o.RuleID != tc.rule || o.Severity != tc.sev {
			t.Errorf("%s: got %+v", tc.rule, o)
		}
	}
	if o, _ := ParseSSHLogin(cases[4].line, known); o.Attributes["key_label"] != "alice" {
		t.Errorf("label missing: %+v", o.Attributes)
	}
	if _, ok := ParseSSHLogin(prefix+"Failed password for root from 1.2.3.4 port 22 ssh2", known); ok {
		t.Error("failed login must not be parsed as accepted")
	}
}

func TestSSHCollectorTailsOnlyNewLines(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "auth.log")
	keys := filepath.Join(dir, "known_keys.txt")
	writeFile(t, keys, "# tim\nSHA256:BDJJET25JWmoK7R57JTTXsL4HyGNgzg3ibGaHKUimEw alice\n")
	old := "Dec  5 10:00:00 h sshd[1]: Accepted publickey for root from 127.0.0.1 port 1 ssh2: ED25519 SHA256:abc\n"
	writeFile(t, log, old)
	c := &SSH{AuthLog: log, KnownKeysFile: keys, Interval: time.Second}
	obs, state, err := c.Collect(context.Background(), "", time.Now())
	if err != nil || len(obs) != 0 {
		t.Fatalf("history must be skipped on first run: %v %v", obs, err)
	}
	appendFile(t, log, "Dec  6 18:38:47 h sshd[2]: Accepted publickey for root from 127.0.0.1 port 2 ssh2: ED25519 SHA256:Nee/TEsm50vQb6bhdGn5P4d957FFhdw7I++P7HK+SX4\nDec  6 18:39:00 h sshd[3]: Accepted publickey for root fr")
	obs, state, err = c.Collect(context.Background(), state, time.Now())
	if err != nil || len(obs) != 1 || obs[0].RuleID != "ssh.login.loopback" {
		t.Fatalf("expected one loopback login, got %+v %v", obs, err)
	}
	appendFile(t, log, "om 192.0.2.8 port 3 ssh2: ED25519 SHA256:BDJJET25JWmoK7R57JTTXsL4HyGNgzg3ibGaHKUimEw\n")
	obs, _, _ = c.Collect(context.Background(), state, time.Now())
	if len(obs) != 1 || obs[0].RuleID != "ssh.login.known" {
		t.Fatalf("partial line must be completed on the next tick, got %+v", obs)
	}
	if !strings.Contains(obs[0].Title, "alice") {
		t.Fatalf("title should mention key owner: %q", obs[0].Title)
	}
}

func TestTailRestartsAfterTruncation(t *testing.T) {
	log := filepath.Join(t.TempDir(), "x.log")
	writeFile(t, log, "a\nb\n")
	var got []string
	fn := func(_ string, l []byte) { got = append(got, string(l)) }
	state, _ := tail([]string{log}, "", fn)
	writeFile(t, log, "c\n") // rotasi copytruncate: file lebih kecil
	if _, err := tail([]string{log}, state, fn); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "c" {
		t.Fatalf("got %v", got)
	}
}

func TestSSHCollectorJournald(t *testing.T) {
	keys := filepath.Join(t.TempDir(), "known_keys.txt")
	writeFile(t, keys, "SHA256:BDJJET25JWmoK7R57JTTXsL4HyGNgzg3ibGaHKUimEw alice\n")

	var seenArgs [][]string
	call := 0
	c := &SSH{
		AuthLog:       "journald",
		KnownKeysFile: keys,
		Interval:      time.Second,
		JournalCmd: func(_ context.Context, args ...string) ([]byte, error) {
			seenArgs = append(seenArgs, args)
			call++
			if call == 1 {
				return []byte("-- cursor: s=cur1;i=1\n"), nil
			}
			lines := `{"__CURSOR":"s=cur2;i=2","SYSLOG_IDENTIFIER":"sshd-session","_PID":"4321","MESSAGE":"Accepted publickey for root from 198.51.100.1 port 22 ssh2: ED25519 SHA256:xBIDNRpRpbhKUXLfSYK4dMtEJna461koGB2cVAIrRYA"}` + "\n" +
				`{"__CURSOR":"s=cur3;i=3","SYSLOG_IDENTIFIER":"sshd","_PID":"4322","MESSAGE":"Accepted publickey for deploy from 203.0.113.38 port 22 ssh2: ED25519 SHA256:BDJJET25JWmoK7R57JTTXsL4HyGNgzg3ibGaHKUimEw"}` + "\n"
			return []byte(lines), nil
		},
	}

	// Putaran pertama melompati histori lama lewat --show-cursor.
	obs, state, err := c.Collect(context.Background(), "", time.Now())
	if err != nil || len(obs) != 0 {
		t.Fatalf("first run must skip history, got %+v %v", obs, err)
	}
	if !strings.Contains(strings.Join(seenArgs[0], " "), "--show-cursor") {
		t.Fatalf("expected --show-cursor on first run, got %v", seenArgs[0])
	}

	// Putaran kedua membaca setelah cursor dan mem-parse sshd-session & sshd.
	obs, nextState, err := c.Collect(context.Background(), state, time.Now())
	if err != nil || len(obs) != 2 {
		t.Fatalf("expected 2 observations, got %+v %v", obs, err)
	}
	if !strings.Contains(strings.Join(seenArgs[1], " "), "--after-cursor=s=cur1;i=1") {
		t.Fatalf("expected --after-cursor, got %v", seenArgs[1])
	}
	if obs[0].RuleID != "ssh.login.unknown_key" || obs[1].RuleID != "ssh.login.known" {
		t.Fatalf("unexpected rules: %+v", obs)
	}
	if !strings.Contains(nextState, "s=cur3;i=3") {
		t.Fatalf("cursor did not advance: %s", nextState)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func appendFile(t *testing.T, path, content string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
}
