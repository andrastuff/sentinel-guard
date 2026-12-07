package rules

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/alert"
	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/event"
)

func obs(rule string, sev event.Severity, key string) collector.Observation {
	return collector.Observation{Type: "ssh_login", RuleID: rule, Severity: sev, Key: key, Title: "t\x07itle", Attributes: map[string]any{"ip": "1.2.3.4"}}
}

func TestCooldownSuppressesAndReportsCount(t *testing.T) {
	e := &Engine{Host: "web-01", MinNotify: event.Warn, Cooldown: 15 * time.Minute, Sinks: []string{"email", "telegram"}}
	now := time.Now()
	b, err := e.Decide([]collector.Observation{obs("ssh.login.loopback", event.Critical, "k")}, now)
	if err != nil || len(b.Outbox) != 2 || len(b.Events) != 1 {
		t.Fatalf("first alert must go to both sinks: %+v %v", b, err)
	}
	for i := 0; i < 3; i++ {
		b, _ = e.Decide([]collector.Observation{obs("ssh.login.loopback", event.Critical, "k")}, now.Add(time.Minute))
		if len(b.Outbox) != 0 || len(b.Events) != 1 {
			t.Fatalf("suppressed alert must still be recorded as event, not notified: %+v", b)
		}
	}
	// state dipulihkan setelah restart
	restarted := &Engine{Host: "web-01", MinNotify: event.Warn, Cooldown: 15 * time.Minute, Sinks: []string{"email"}}
	restarted.Load(b.Cursors[0].Value)
	b, _ = restarted.Decide([]collector.Observation{obs("ssh.login.loopback", event.Critical, "k")}, now.Add(20*time.Minute))
	if len(b.Outbox) != 1 {
		t.Fatalf("after cooldown the alert must be sent again: %+v", b)
	}
	var env alert.Envelope
	if err := json.Unmarshal(b.Outbox[0].Body, &env); err != nil || env.Alert.Suppressed != 3 || env.Alert.Title != "title" {
		t.Fatalf("want suppressed=3 and cleaned title, got %+v", env.Alert)
	}
}

func TestInfoGoesToDigestAndOverrides(t *testing.T) {
	e := &Engine{Host: "h", MinNotify: event.Warn, Cooldown: time.Minute, Sinks: []string{"email"},
		Overrides: map[string]string{"ssh.login.known": "warn", "web.scan": "off"}}
	b, _ := e.Decide([]collector.Observation{
		obs("persistence.baseline", event.Info, ""),
		obs("ssh.login.known", event.Info, "a"),
		obs("web.scan", event.Warn, "b"),
	}, time.Now())
	if len(b.Digest) != 1 || b.Digest[0].RuleID != "persistence.baseline" {
		t.Fatalf("info must go to digest: %+v", b.Digest)
	}
	if len(b.Outbox) != 1 || len(b.Events) != 2 {
		t.Fatalf("override to warn notifies, off drops: %+v", b)
	}
}

func TestOversizedAttributesAreTruncated(t *testing.T) {
	big := make([]byte, 20000)
	for i := range big {
		big[i] = 'a'
	}
	e := &Engine{Host: "h", MinNotify: event.Warn, Cooldown: time.Minute, Sinks: []string{"email"}}
	o := obs("x", event.Critical, "k")
	o.Attributes = map[string]any{"blob": string(big)}
	b, err := e.Decide([]collector.Observation{o}, time.Now())
	if err != nil || b.Events[0].Attributes["blob"] != nil || len(b.Outbox[0].Body) > 16*1024 {
		t.Fatalf("oversized attributes must be dropped: %v", err)
	}
}
