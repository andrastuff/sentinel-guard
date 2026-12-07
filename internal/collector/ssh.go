package collector

import (
	"context"
	"net"
	"regexp"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

var acceptedLine = regexp.MustCompile(`sshd\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port (\d+)(?: ssh2)?(?:: (\S+) (SHA256:[A-Za-z0-9+/=]+))?`)

// SSH membaca auth.log dan menilai setiap login yang berhasil.
type SSH struct {
	AuthLog       string
	KnownKeysFile string
	Interval      time.Duration
}

func (c *SSH) Name() string           { return "ssh" }
func (c *SSH) Every() time.Duration   { return c.Interval }
func (c *SSH) FromStartState() string { return fromStartTailState }

func (c *SSH) Collect(_ context.Context, state string, _ time.Time) ([]Observation, string, error) {
	known, err := LoadKnownKeys(c.KnownKeysFile)
	if err != nil {
		return nil, state, err
	}
	var obs []Observation
	next, err := tail([]string{c.AuthLog}, state, func(_ string, line []byte) {
		if o, ok := ParseSSHLogin(string(line), known); ok {
			obs = append(obs, o)
		}
	})
	return obs, next, err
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
