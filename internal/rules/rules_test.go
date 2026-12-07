package rules

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/alert"
	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/event"
	"github.com/andrastuff/sentinel-guard/internal/spool"
)

func obs(rule string, sev event.Severity, key, ip string) collector.Observation {
	return collector.Observation{Type: "web", RuleID: rule, Severity: sev, Key: key, Title: "t\x07itle", Attributes: map[string]any{"ip": ip}}
}

func engine(channels ...string) *Engine {
	return &Engine{
		Host: "web-01", Cooldown: 15 * time.Minute, WarnDelay: 2 * time.Minute,
		Routes: map[event.Severity]Route{
			event.Critical: {Channels: channels},
			event.Warn:     {Channels: channels},
			event.Info:     {Digest: true},
		},
	}
}

func decode(t *testing.T, m spool.Message) alert.Alert {
	t.Helper()
	var env alert.Envelope
	if err := json.Unmarshal(m.Body, &env); err != nil || env.Alert == nil {
		t.Fatalf("bad outbox body: %v", err)
	}
	return *env.Alert
}

func TestBurstFoldsIntoOneAlertAndOneRollup(t *testing.T) {
	e := engine("email", "telegram")
	now := time.Now()
	b, err := e.Decide([]collector.Observation{obs("web.ioc_hit", event.Critical, "k", "192.0.2.1")}, now)
	if err != nil || len(b.Outbox) != 2 || len(b.Events) != 1 || !b.Outbox[0].NotBefore.IsZero() {
		t.Fatalf("first critical alert goes to both channels immediately: %+v %v", b.Outbox, err)
	}
	if a := decode(t, b.Outbox[0]); a.Title != "title" {
		t.Fatalf("title not cleaned: %q", a.Title)
	}
	// 2.800 hit dari beberapa IP dalam jendela yang sama: tidak ada pesan baru.
	for i := 0; i < 2800; i++ {
		ip := []string{"192.0.2.1", "198.51.100.7", "203.0.113.9"}[i%3]
		b, _ = e.Decide([]collector.Observation{obs("web.ioc_hit", event.Critical, "k", ip)}, now.Add(time.Minute))
		if len(b.Outbox) != 0 || len(b.Events) != 1 || len(b.Digest) != 1 {
			t.Fatalf("suppressed hit must be recorded but not notified: %+v", b)
		}
	}
	if b, _ := e.Tick(now.Add(10 * time.Minute)); len(b.Outbox) != 0 {
		t.Fatal("rollup must wait for the window to end")
	}
	// State bertahan saat restart.
	restarted := engine("email")
	restarted.Load(b.Cursors[0].Value)
	b, _ = restarted.Tick(now.Add(16 * time.Minute))
	if len(b.Outbox) != 1 {
		t.Fatalf("one rollup per channel expected: %+v", b.Outbox)
	}
	a := decode(t, b.Outbox[0])
	if !a.Rollup || a.Suppressed != 2800 || !strings.HasPrefix(a.Title, "Masih berlangsung (+2800)") {
		t.Fatalf("rollup %+v", a)
	}
	if ips, _ := a.Attributes["ip_teratas"].([]any); len(ips) != 3 {
		t.Fatalf("top ips %v", a.Attributes["ip_teratas"])
	}
	// Aktivitas lanjutan masuk jendela baru, bukan alert baru.
	b, _ = restarted.Decide([]collector.Observation{obs("web.ioc_hit", event.Critical, "k", "192.0.2.1")}, now.Add(17*time.Minute))
	if len(b.Outbox) != 0 {
		t.Fatal("activity right after a rollup must fold into the next window")
	}
	if b, _ := restarted.Tick(now.Add(17 * time.Minute)); len(b.Outbox) != 0 {
		t.Fatal("no rollup before the new window ends")
	}
	if b, _ := restarted.Tick(now.Add(40 * time.Minute)); len(b.Outbox) != 1 {
		t.Fatal("second window rollup expected")
	}
	if b, _ := restarted.Tick(now.Add(80 * time.Minute)); len(b.Outbox) != 0 {
		t.Fatal("quiet window sends nothing")
	}
}

func TestRoutesOverridesAndWarnDelay(t *testing.T) {
	e := engine("telegram")
	e.Overrides = map[string]string{"ssh.login.known": "warn", "web.scan": "off"}
	now := time.Now()
	b, _ := e.Decide([]collector.Observation{
		obs("persistence.baseline", event.Info, "", ""),
		obs("ssh.login.known", event.Info, "a", ""),
		obs("web.scan", event.Warn, "b", ""),
	}, now)
	if len(b.Events) != 2 || len(b.Digest) != 2 {
		t.Fatalf("off drops the rule entirely, others are counted for the digest: %+v", b)
	}
	if len(b.Outbox) != 1 || b.Outbox[0].Sink != "telegram" || !b.Outbox[0].NotBefore.Equal(now.Truncate(2*time.Minute).Add(2*time.Minute)) {
		t.Fatalf("warn is delayed for batching: %+v", b.Outbox)
	}
}

func TestSilenceKeepsCriticalOnly(t *testing.T) {
	e := engine("email")
	e.Silenced = func(time.Time) (Silence, bool) { return Silence{Reason: "deploy"}, true }
	b, _ := e.Decide([]collector.Observation{
		obs("persistence.modified", event.Warn, "w", ""),
		obs("ssh.login.loopback", event.Critical, "c", ""),
	}, time.Now())
	if len(b.Outbox) != 1 || len(b.Digest) != 2 {
		t.Fatalf("silence: warn to digest only, critical still sent: %+v", b)
	}
	if a := decode(t, b.Outbox[0]); a.Attributes["mode_senyap"] != "deploy" {
		t.Fatalf("critical alert must say silence is active: %+v", a.Attributes)
	}
}

func TestOversizedAttributesAreTruncated(t *testing.T) {
	big := strings.Repeat("a", 20000)
	e := engine("email")
	o := obs("x", event.Critical, "k", "")
	o.Attributes = map[string]any{"blob": big}
	b, err := e.Decide([]collector.Observation{o}, time.Now())
	if err != nil || b.Events[0].Attributes["blob"] != nil || len(b.Outbox[0].Body) > spool.MaxMessageBytes {
		t.Fatalf("oversized attributes must be dropped: %v", err)
	}
}

func TestRealtimeBypassesRoutesDelayAndSilence(t *testing.T) {
	e := engine("email")
	e.Routes[event.Info] = Route{Digest: true} // info biasanya hanya ringkasan
	e.Realtime = map[string]bool{"ssh.login.known": true, "web.admin_action": true}
	e.AllChannels = []string{"email"}
	e.Silenced = func(time.Time) (Silence, bool) { return Silence{Reason: "deploy"}, true }
	now := time.Now()
	b, _ := e.Decide([]collector.Observation{
		obs("ssh.login.known", event.Info, "dev|203.0.113.5|SHA256:x", ""),
		obs("web.admin_action", event.Warn, "admin", ""),
		obs("web.scan", event.Warn, "scan", ""),
	}, now)
	if len(b.Outbox) != 2 {
		t.Fatalf("login + admin action sent immediately even when silenced, scan held: %+v", b.Outbox)
	}
	for _, m := range b.Outbox {
		if !m.NotBefore.IsZero() {
			t.Fatalf("realtime must not be delayed: %+v", m)
		}
	}
	// pengulangan login dalam jendela digabung; rollup-nya ikut tingkat asli (info = ringkasan)
	b, _ = e.Decide([]collector.Observation{obs("ssh.login.known", event.Info, "dev|203.0.113.5|SHA256:x", "")}, now.Add(time.Minute))
	if len(b.Outbox) != 0 {
		t.Fatal("repeat login within window is folded")
	}
	if b, _ = e.Tick(now.Add(e.Cooldown + time.Minute)); len(b.Outbox) != 0 {
		t.Fatalf("info rollup goes to the digest only: %+v", b.Outbox)
	}
}

func TestWarnWindowsAreAligned(t *testing.T) {
	e := engine("email")
	e.WarnDelay = 5 * time.Minute
	base := time.Date(2026, 12, 8, 10, 0, 30, 0, time.UTC)
	var due []time.Time
	for i, at := range []time.Duration{0, 90 * time.Second, 3 * time.Minute} {
		b, _ := e.Decide([]collector.Observation{obs("web.scan", event.Warn, fmt.Sprint("k", i), "")}, base.Add(at))
		due = append(due, b.Outbox[0].NotBefore)
	}
	for _, d := range due {
		if !d.Equal(time.Date(2026, 12, 8, 10, 5, 0, 0, time.UTC)) {
			t.Fatalf("warns in one window share one send time: %v", due)
		}
	}
}

func TestOverrideAndRolloverClearStickyCooldownSeverity(t *testing.T) {
	now := time.Now()
	// Simulasi state lama dari spool.db dengan ssh.login.known = warn.
	old := engine("email")
	_, err := old.Decide([]collector.Observation{obs("ssh.login.known", event.Warn, "root|1.2.3.4|k", "Login SSH")}, now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := old.Decide([]collector.Observation{obs("ssh.login.known", event.Warn, "root|1.2.3.4|k", "Login SSH")}, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	var saved string
	for _, c := range b.Cursors {
		if c.Source == StateSource {
			saved = c.Value
		}
	}

	// 1. Rollover window ke jendela berikutnya tidak mewariskan "warn" lama bila kejadian baru adalah "info".
	restarted := engine("email")
	restarted.Routes[event.Info] = Route{Digest: true}
	restarted.Load(saved)
	// Jendela pertama berakhir dan mengirim rollup warn lama, lalu reset Severity jendela baru ke kosong.
	tick1, err := restarted.Tick(now.Add(restarted.Cooldown + time.Minute))
	if err != nil || len(tick1.Outbox) != 1 {
		t.Fatalf("expected old window rollup once, got %+v err=%v", tick1.Outbox, err)
	}
	// Kejadian berikutnya datang sebagai info: tidak boleh terangkat kembali ke warn.
	if _, err := restarted.Decide([]collector.Observation{obs("ssh.login.known", event.Info, "root|1.2.3.4|k", "Login SSH")}, now.Add(restarted.Cooldown+2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	tick2, err := restarted.Tick(now.Add(2*restarted.Cooldown + 3*time.Minute))
	if err != nil || len(tick2.Outbox) != 0 {
		t.Fatalf("new window info rollup must stay info (digest only), got outbox=%+v err=%v", tick2.Outbox, err)
	}

	// 2. Override eksplisit (mis. ssh.login.known=info) langsung menurunkan state warn lama saat Load().
	withOverride := engine("email")
	withOverride.Routes[event.Info] = Route{Digest: true}
	withOverride.Overrides = map[string]string{"ssh.login.known": "info"}
	withOverride.Load(saved)
	tickOv, err := withOverride.Tick(now.Add(withOverride.Cooldown + time.Minute))
	if err != nil || len(tickOv.Outbox) != 0 {
		t.Fatalf("override=info must downgrade persisted warn immediately, got %+v err=%v", tickOv.Outbox, err)
	}
}
