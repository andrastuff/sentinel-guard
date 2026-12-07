package spool

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoryStoreReadOnlyAndPrune(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "spool.db")

	if _, err := OpenReadOnly(ctx, dbPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing db must return ErrNotExist, got %v", err)
	}

	q, err := Open(ctx, dbPath, 1024*1024, 72*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	q.StoreEvents = false
	defer q.Close()

	now := time.Now().UTC()
	attrs, _ := json.Marshal(map[string]any{"attributes": map[string]any{"ip": "198.51.100.7", "user": "root"}})
	err = q.Commit(ctx, Batch{
		History: []HistoryEntry{
			{EventID: "old", OccurredAt: now.Add(-HistoryMaxAge - time.Hour), RuleID: "ssh.login.known", Type: "ssh_login", Severity: "info", Title: "old", Body: attrs},
			{EventID: "w1", OccurredAt: now.Add(-2 * time.Hour), RuleID: "web.scan", Type: "web", Severity: "warn", Title: "scan", Body: attrs},
			{EventID: "c1", OccurredAt: now.Add(-30 * time.Minute), RuleID: "ssh.login.unknown_key", Type: "ssh_login", Severity: "critical", Title: "unknown key", Body: attrs},
			{EventID: "r1", OccurredAt: now.Add(-10 * time.Minute), RuleID: "web.scan", Type: "rollup", Severity: "warn", Title: "Masih berlangsung (+19): scan", Suppressed: 19, Body: attrs},
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	ro, err := OpenReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()

	all, err := ro.Recent(ctx, RecentFilter{Since: now.Add(-24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if len(all.Items) != 3 {
		t.Fatalf("expected 3 retained items (old pruned), got %d: %+v", len(all.Items), all.Items)
	}
	if all.Items[0].EventID != "r1" || !all.Items[0].Rollup || all.Items[0].Suppressed != 19 {
		t.Fatalf("unexpected newest item: %+v", all.Items[0])
	}
	if string(all.Items[1].Attributes) == "" {
		t.Fatalf("expected attributes to be preserved")
	}

	critOnly, err := ro.Recent(ctx, RecentFilter{Since: now.Add(-24 * time.Hour), Severity: "critical"})
	if err != nil {
		t.Fatal(err)
	}
	if len(critOnly.Items) != 1 || critOnly.Items[0].EventID != "c1" {
		t.Fatalf("expected 1 critical item, got %+v", critOnly.Items)
	}

	sshOnly, err := ro.Recent(ctx, RecentFilter{Since: now.Add(-24 * time.Hour), RulePrefix: "ssh."})
	if err != nil {
		t.Fatal(err)
	}
	if len(sshOnly.Items) != 1 || sshOnly.Items[0].RuleID != "ssh.login.unknown_key" {
		t.Fatalf("expected 1 ssh item, got %+v", sshOnly.Items)
	}

	// Wildcard '_' harus di-escape sebagai karakter literal pada RulePrefix.
	literalUnderscore, err := ro.Recent(ctx, RecentFilter{Since: now.Add(-24 * time.Hour), RulePrefix: "ssh_"})
	if err != nil {
		t.Fatal(err)
	}
	if len(literalUnderscore.Items) != 0 {
		t.Fatalf("expected 0 items for literal prefix ssh_, got %+v", literalUnderscore.Items)
	}

	// Verify summary counts rollup Suppressed accurately (1 alert + 19 suppressed = 20 hits)
	var webHits int
	for _, s := range all.Summary {
		if s.RuleID == "web.scan" {
			webHits = s.TotalHits
		}
	}
	if webHits != 20 {
		t.Fatalf("expected web.scan TotalHits=20, got %d (%+v)", webHits, all.Summary)
	}

	// Filter Until membuang item terbaru r1 (-10m) dan hanya menyisakan w1 (-2h) & c1 (-30m).
	bounded, err := ro.Recent(ctx, RecentFilter{Since: now.Add(-3 * time.Hour), Until: now.Add(-20 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if len(bounded.Items) != 2 || bounded.Items[0].EventID != "c1" || bounded.Items[1].EventID != "w1" {
		t.Fatalf("expected c1 and w1 within Until bound, got %+v", bounded.Items)
	}
}

func TestOpenReadOnlyConcurrentWithActiveWALWriter(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "spool.db")
	writer, err := Open(ctx, dbPath, 1024*1024, 72*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	now := time.Now().UTC()
	if err := writer.Commit(ctx, Batch{
		History: []HistoryEntry{{EventID: "live1", OccurredAt: now, RuleID: "ssh.login.known", Type: "ssh_login", Severity: "info", Title: "live", Body: []byte(`{}`)}},
	}, now); err != nil {
		t.Fatal(err)
	}

	ro, err := OpenReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	rep, err := ro.Recent(ctx, RecentFilter{Since: now.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 || rep.Items[0].EventID != "live1" {
		t.Fatalf("concurrent OpenReadOnly missed committed WAL item: %+v", rep.Items)
	}
	if err := writer.SetCursor(ctx, "persistence", `{"init":true,"files":{}}`); err != nil {
		t.Fatal(err)
	}
	got, err := writer.Cursor(ctx, "persistence")
	if err != nil || got != `{"init":true,"files":{}}` {
		t.Fatalf("SetCursor/Cursor mismatch: got=%q err=%v", got, err)
	}
}
