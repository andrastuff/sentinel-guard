package collector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

var acceptedLine = regexp.MustCompile(`(?:sshd|sshd-session)\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port (\d+)(?: ssh2)?(?:: (\S+) (SHA256:[A-Za-z0-9+/=]+))?`)

// SSH membaca auth.log/secure atau journald dan menilai setiap login yang berhasil.
type SSH struct {
	AuthLog       string
	KnownKeysFile string
	Interval      time.Duration
	// JournalCmd opsional (untuk unit test); nil = memanggil journalctl sistem.
	JournalCmd func(ctx context.Context, args ...string) ([]byte, error)
}

func (c *SSH) Name() string           { return "ssh" }
func (c *SSH) Every() time.Duration   { return c.Interval }
func (c *SSH) FromStartState() string { return fromStartTailState }

func (c *SSH) Collect(ctx context.Context, state string, now time.Time) ([]Observation, string, error) {
	known, err := LoadKnownKeys(c.KnownKeysFile)
	if err != nil {
		return nil, state, err
	}
	if c.AuthLog == "journald" {
		return c.collectJournal(ctx, state, now, known)
	}
	var obs []Observation
	next, err := tail([]string{c.AuthLog}, state, func(_ string, line []byte) {
		if o, ok := ParseSSHLogin(string(line), known); ok {
			obs = append(obs, o)
		}
	})
	return obs, next, err
}

type journalState struct {
	Cursor string `json:"journal_cursor,omitempty"`
	Since  string `json:"since,omitempty"`
}

func (c *SSH) runJournalctl(ctx context.Context, args ...string) ([]byte, error) {
	if c.JournalCmd != nil {
		return c.JournalCmd(ctx, args...)
	}
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("journalctl: %w: %s", err, Clean(msg, 200))
		}
		return nil, fmt.Errorf("journalctl: %w", err)
	}
	return out, nil
}

func (c *SSH) collectJournal(ctx context.Context, state string, now time.Time, known KnownKeys) ([]Observation, string, error) {
	baseArgs := []string{"-q", "--no-pager", "-t", "sshd", "-t", "sshd-session"}
	if state == "" {
		out, err := c.runJournalctl(ctx, append(baseArgs, "-n", "0", "--show-cursor")...)
		if err != nil {
			return nil, state, err
		}
		cur := parseCursorLine(out)
		raw, _ := json.Marshal(journalState{Cursor: cur, Since: now.UTC().Format("2006-01-02 15:04:05 UTC")})
		return nil, string(raw), nil
	}

	args := append([]string{}, baseArgs...)
	var curState journalState
	if state == fromStartTailState {
		args = append(args, "-o", "json", "-b")
	} else {
		if err := json.Unmarshal([]byte(state), &curState); err != nil {
			curState = journalState{Since: now.UTC().Format("2006-01-02 15:04:05 UTC")}
		}
		args = append(args, "-o", "json")
		switch {
		case curState.Cursor != "":
			args = append(args, "--after-cursor="+curState.Cursor)
		case curState.Since != "":
			args = append(args, "--since="+curState.Since)
		default:
			args = append(args, "--since="+now.UTC().Format("2006-01-02 15:04:05 UTC"))
		}
	}

	out, err := c.runJournalctl(ctx, args...)
	if err != nil {
		return nil, state, err
	}
	var obs []Observation
	nextCursor := curState.Cursor
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var entry struct {
			Cursor string `json:"__CURSOR"`
			Ident  string `json:"SYSLOG_IDENTIFIER"`
			PID    string `json:"_PID"`
			Msg    any    `json:"MESSAGE"`
		}
		if json.Unmarshal(line, &entry) != nil {
			continue
		}
		if entry.Cursor != "" {
			nextCursor = entry.Cursor
		}
		msg, ok := entry.Msg.(string)
		if !ok || msg == "" {
			continue
		}
		ident := entry.Ident
		if ident == "" {
			ident = "sshd"
		}
		pid := entry.PID
		if pid == "" {
			pid = "0"
		}
		if o, ok := ParseSSHLogin(fmt.Sprintf("%s[%s]: %s", ident, pid, msg), known); ok {
			obs = append(obs, o)
		}
	}
	if err := scanner.Err(); err != nil {
		return obs, state, err
	}
	if state == fromStartTailState {
		return obs, state, nil
	}
	next := journalState{Cursor: nextCursor}
	if next.Cursor == "" {
		next.Since = now.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	raw, _ := json.Marshal(next)
	return obs, string(raw), nil
}

func parseCursorLine(out []byte) string {
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "-- cursor:"); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// ParseSSHLogin mengubah satu baris "Accepted ..." menjadi observasi.
// Urutan prioritas: loopback > password > key tidak dikenal > key dikenal.
func ParseSSHLogin(line string, known KnownKeys) (Observation, bool) {
	m := acceptedLine.FindStringSubmatch(line)
	if m == nil {
		return Observation{}, false
	}
	method, user, ip, keyType, fp := m[1], Clean(m[2], 64), Clean(m[3], 64), m[5], m[6]
	label, isKnown := known[fp]
	loopback := false
	if parsed := net.ParseIP(ip); parsed != nil && parsed.IsLoopback() {
		loopback = true
	}
	attrs := map[string]any{"user": user, "ip": ip, "method": Clean(method, 40)}
	if fp != "" {
		attrs["fingerprint"] = Clean(fp, 64)
		attrs["key_type"] = Clean(keyType, 20)
	}
	if isKnown && label != "" {
		attrs["key_label"] = label
	}
	o := Observation{Type: "ssh_login", Attributes: attrs, Key: user + "|" + ip + "|" + fp}
	switch {
	case loopback:
		o.RuleID, o.Severity = "ssh.login.loopback", event.Critical
		o.Title = "Login SSH " + user + " dari loopback " + ip + " (pola pivot webshell → root)"
	case method != "publickey":
		o.RuleID, o.Severity = "ssh.login.password", event.Critical
		o.Title = "Login SSH " + user + " dari " + ip + " memakai " + Clean(method, 40)
	case len(known) > 0 && !isKnown:
		o.RuleID, o.Severity = "ssh.login.unknown_key", event.Critical
		o.Title = "Login SSH " + user + " dari " + ip + " dengan key TIDAK DIKENAL " + Clean(fp, 64)
	default:
		o.RuleID, o.Severity = "ssh.login.known", event.Info
		who := label
		if who == "" {
			who = "key " + Clean(fp, 64)
		}
		o.Title = "Login SSH " + user + " dari " + ip + " (" + who + ")"
	}
	o.Key = o.RuleID + "|" + o.Key
	return o, true
}
