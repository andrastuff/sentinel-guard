package spool

import (
	"context"
	"database/sql"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

func TestMigrateV1ToV2KeepsPending(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "spool.db")
	// buat database v1 persis seperti versi sebelumnya
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: "/" + filepath.ToSlash(path)}).String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA journal_mode=WAL;" + schema); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO pending VALUES (1, 'old', X'7B7D', 1, 1)"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	q, err := Open(ctx, path, 1<<20, time.Hour*24*365*100)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	var version int
	if err := q.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 3 {
		t.Fatalf("want schema 3, got %d %v", version, err)
	}
	items, err := q.Batch(ctx, 10, time.UnixMilli(2))
	if err != nil || len(items) != 1 || items[0].ID != "old" {
		t.Fatalf("pending event lost in migration: %v %v", items, err)
	}
}

func TestCommitOutboxRetryAckAndDigest(t *testing.T) {
	ctx := context.Background()
	q, err := Open(ctx, filepath.Join(t.TempDir(), "spool.db"), 1<<20, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	q.StoreEvents = false
	now := time.Now()
	err = q.Commit(ctx, Batch{
		Events:  []event.Event{{SchemaVersion: 1, EventID: "e1", Type: "ssh_login", RuleID: "r", Severity: event.Critical, Attributes: map[string]any{}}},
		Outbox:  []Message{{Sink: "email", Body: []byte(`{"kind":"alert"}`)}, {Sink: "telegram", Body: []byte(`{}`)}},
		Digest:  []DigestEntry{{RuleID: "ssh.login.known", Sample: []byte(`{"title":"a"}`)}, {RuleID: "ssh.login.known", Sample: []byte(`{"title":"b"}`)}},
		Cursors: []Cursor{{Source: "collector.ssh", Value: "42"}},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if items, _ := q.Batch(ctx, 10, now); len(items) != 0 {
		t.Fatal("events must not be stored without webhook")
	}
	if v, _ := q.Cursor(ctx, "collector.ssh"); v != "42" {
		t.Fatalf("cursor %q", v)
	}
	due, err := q.OutboxDue(ctx, "email", 10, now)
	if err != nil || len(due) != 1 {
		t.Fatalf("due %v %v", due, err)
	}
	if err := q.OutboxRetry(ctx, due, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if due, _ := q.OutboxDue(ctx, "email", 10, now); len(due) != 0 {
		t.Fatal("retried message must wait until next_at")
	}
	due, _ = q.OutboxDue(ctx, "email", 10, now.Add(2*time.Minute))
	if len(due) != 1 || due[0].Attempts != 1 {
		t.Fatalf("retry not due: %+v", due)
	}
	if err := q.OutboxAck(ctx, due); err != nil {
		t.Fatal(err)
	}
	n, err := q.FlushDigest(ctx, []string{"email"}, func(rows []DigestRow) ([]byte, error) {
		if len(rows) != 1 || rows[0].Count != 2 || string(rows[0].Sample) != `{"title":"b"}` {
			t.Fatalf("digest rows %+v", rows)
		}
		return []byte(`{"kind":"digest"}`), nil
	}, now)
	if err != nil || n != 1 {
		t.Fatalf("flush %d %v", n, err)
	}
	if due, _ := q.OutboxDue(ctx, "email", 10, now.Add(3*time.Minute)); len(due) != 1 || string(due[0].Body) != `{"kind":"digest"}` {
		t.Fatalf("digest not queued: %+v", due)
	}
	if n, _ := q.FlushDigest(ctx, []string{"email"}, nil, now); n != 0 {
		t.Fatal("digest must be emptied after flush")
	}
}
