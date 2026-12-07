package notify

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/alert"
	"github.com/andrastuff/sentinel-guard/internal/spool"
)

type fakeSender struct {
	fail     bool
	subjects []string
	bodies   []string
}

func (f *fakeSender) Name() string { return "email" }
func (f *fakeSender) Send(_ context.Context, subject, body string) error {
	if f.fail {
		return errors.New("smtp down")
	}
	f.subjects = append(f.subjects, subject)
	f.bodies = append(f.bodies, body)
	return nil
}

func queueWith(t *testing.T, bodies ...any) *spool.Queue {
	t.Helper()
	q, err := spool.Open(context.Background(), filepath.Join(t.TempDir(), "s.db"), 1<<20, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.Close() })
	var msgs []spool.Message
	for _, b := range bodies {
		raw, _ := json.Marshal(b)
		msgs = append(msgs, spool.Message{Sink: "email", Body: raw})
	}
	if err := q.Commit(context.Background(), spool.Batch{Outbox: msgs}, time.Now()); err != nil {
		t.Fatal(err)
	}
	return q
}

func TestAlertsAreBatchedIntoOneMessage(t *testing.T) {
	a1 := alert.Alert{Host: "web-01", RuleID: "web.scan", Severity: "warn", Title: "scan", OccurredAt: time.Now()}
	a2 := alert.Alert{Host: "web-01", RuleID: "ssh.login.loopback", Severity: "critical", Title: "Login SSH root dari loopback", OccurredAt: time.Now(),
		Attributes: map[string]any{"ip": "127.0.0.1"}, Suppressed: 2}
	digest := alert.Digest{Host: "web-01", At: time.Now(), Lines: []alert.DigestLine{{RuleID: "ssh.login.known", Count: 7}}}
	q := queueWith(t, alert.Envelope{Kind: "alert", Alert: &a1}, alert.Envelope{Kind: "alert", Alert: &a2},
		alert.Envelope{Kind: "digest", Digest: &digest}, "garbage")
	s := &fakeSender{}
	n, err := DeliverOnce(context.Background(), q, s, time.UTC, time.Second, time.Now())
	if err != nil || n != 4 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if len(s.subjects) != 2 {
		t.Fatalf("want 1 alert message + 1 digest, got %v", s.subjects)
	}
	if !strings.HasPrefix(s.subjects[0], "[Sentinel][CRITICAL] web-01: 2 alert") || !strings.Contains(s.bodies[0], "+2 kejadian serupa") ||
		!strings.Contains(s.bodies[0], "dikutip apa adanya") {
		t.Fatalf("alert message: %q\n%s", s.subjects[0], s.bodies[0])
	}
	if !strings.Contains(s.subjects[1], "RINGKASAN") || !strings.Contains(s.bodies[1], "ssh.login.known") {
		t.Fatalf("digest message: %q", s.subjects[1])
	}
	if n, _ := DeliverOnce(context.Background(), q, s, time.UTC, time.Second, time.Now().Add(time.Hour)); n != 0 {
		t.Fatal("outbox must be empty after ack")
	}
}

func TestFailedSendIsRetriedWithBackoff(t *testing.T) {
	a := alert.Alert{Host: "h", RuleID: "r", Severity: "critical", Title: "x", OccurredAt: time.Now()}
	q := queueWith(t, alert.Envelope{Kind: "alert", Alert: &a})
	s := &fakeSender{fail: true}
	now := time.Now()
	if _, err := DeliverOnce(context.Background(), q, s, time.UTC, time.Second, now); err == nil {
		t.Fatal("expected error")
	}
	if n, _ := DeliverOnce(context.Background(), q, s, time.UTC, time.Second, now.Add(10*time.Second)); n != 0 {
		t.Fatal("must wait for backoff")
	}
	s.fail = false
	if n, err := DeliverOnce(context.Background(), q, s, time.UTC, time.Second, now.Add(31*time.Second)); n != 1 || err != nil {
		t.Fatalf("retry: %d %v", n, err)
	}
}
