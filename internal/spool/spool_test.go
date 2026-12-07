package spool

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

func TestRestartKeepsEventAndCursor(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "spool.db")
	q := openTest(t, path, 4096)
	now := time.Now()
	ev := sampleEvent("event-one", "ssh_login", now)
	if err := q.Enqueue(ctx, ev, &Cursor{Source: "ssh", Value: "cursor-one"}, now); err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue(ctx, ev, &Cursor{Source: "ssh", Value: "must-roll-back"}, now); err == nil {
		t.Fatal("expected duplicate ID to fail")
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	q = openTest(t, path, 4096)
	if value, err := q.Cursor(ctx, "ssh"); err != nil || value != "cursor-one" {
		t.Fatalf("cursor %q: %v", value, err)
	}
	items := batchTest(t, q, now)
	if len(items) != 1 || items[0].ID != ev.EventID {
		t.Fatalf("unexpected batch: %+v", items)
	}
	var stored event.Event
	if err := json.Unmarshal(items[0].Body, &stored); err != nil || stored.Sequence != 1 {
		t.Fatalf("unexpected durable sequence %d: %v", stored.Sequence, err)
	}
	if err := q.Ack(ctx, items); err != nil {
		t.Fatal(err)
	}
	if pending := batchTest(t, q, now); len(pending) != 0 {
		t.Fatal("acknowledged event is still pending")
	}
}

func TestQuotaKeepsAnomalyAndExpiresByAge(t *testing.T) {
	ctx := context.Background()
	q := openTest(t, filepath.Join(t.TempDir(), "spool.db"), 300)
	now := time.Now()
	for _, ev := range []event.Event{sampleEvent("heartbeat-one", "heartbeat", now), sampleEvent("ssh-event-one", "ssh_login", now)} {
		if err := q.Enqueue(ctx, ev, nil, now); err != nil {
			t.Fatal(err)
		}
	}
	if pending := batchTest(t, q, now); len(pending) != 1 || pending[0].ID != "ssh-event-one" {
		t.Fatalf("quota failed to prioritize anomaly: %+v", pending)
	}
	if pending := batchTest(t, q, now.Add(2*time.Hour)); len(pending) != 0 {
		t.Fatal("expired event is still pending")
	}
	status, err := q.Status(ctx)
	if err != nil || status.Lost != 2 || !status.Oldest.IsZero() {
		t.Fatalf("unexpected queue status: %+v %v", status, err)
	}
}

func TestInterruptedWriteRecovers(t *testing.T) {
	if path := os.Getenv("SENTINEL_SPOOL_CRASH_TEST_PATH"); path != "" {
		writeWithoutCommit(t, path)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "spool.db")
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInterruptedWriteRecovers$")
	cmd.Env = append(os.Environ(), "SENTINEL_SPOOL_CRASH_TEST_PATH="+path)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	defer cmd.Process.Kill()
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("child did not reach uncommitted write: %q %v", line, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("expected child to be interrupted")
	}
	q := openTest(t, path, 4096)
	if got, err := q.Cursor(ctx, "ssh"); err != nil || got != "committed" {
		t.Fatalf("committed cursor was not recovered: %q %v", got, err)
	}
	if got := batchTest(t, q, time.Now()); len(got) != 1 || got[0].ID != "committed-event" {
		t.Fatalf("recovered events: %+v", got)
	}
}

func writeWithoutCommit(t *testing.T, path string) {
	t.Helper()
	ctx := context.Background()
	q := openTest(t, path, 4096)
	now := time.Now()
	if err := q.Enqueue(ctx, sampleEvent("committed-event", "ssh_login", now), &Cursor{Source: "ssh", Value: "committed"}, now); err != nil {
		t.Fatal(err)
	}
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM pending; UPDATE cursors SET value = 'uncommitted'"); err != nil {
		t.Fatal(err)
	}
	fmt.Println("ready")
	time.Sleep(30 * time.Second)
}

func sampleEvent(id, kind string, now time.Time) event.Event {
	return event.Event{
		SchemaVersion: 1, EventID: id, Type: kind, RuleID: kind,
		Severity: event.Info, OccurredAt: now.UTC(), BootID: "test-boot", Attributes: map[string]any{},
	}
}

func openTest(t *testing.T, path string, maxBytes int64) *Queue {
	t.Helper()
	q, err := Open(context.Background(), path, maxBytes, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.Close() })
	return q
}

func batchTest(t *testing.T, q *Queue, now time.Time) []Item {
	t.Helper()
	items, err := q.Batch(context.Background(), 10, now)
	if err != nil {
		t.Fatal(err)
	}
	return items
}
