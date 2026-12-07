package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
	"github.com/andrastuff/sentinel-guard/internal/spool"
	"github.com/andrastuff/sentinel-guard/internal/webhook"
)

func TestHeartbeatReplayAndRejectedEventIsolation(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	path := filepath.Join(t.TempDir(), "spool.db")
	q := openDeliveryQueue(t, path)
	now := time.Now()
	if err := enqueueHeartbeat(ctx, q, "test-boot", "test-version", now); err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue(ctx, event.Event{
		SchemaVersion: 1, EventID: "reject-this", Type: "agent", RuleID: "test", Severity: event.Warn,
		BootID: "test-boot", OccurredAt: now.UTC(), Attributes: map[string]any{},
	}, nil, now); err != nil {
		t.Fatal(err)
	}
	var responseCode atomic.Int32
	responseCode.Store(http.StatusUnauthorized)
	accepted := make(chan event.Event, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if code := responseCode.Load(); code != 0 {
			w.WriteHeader(int(code))
			return
		}
		var batch struct{ Events []event.Event }
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil || len(batch.Events) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, ev := range batch.Events {
			if ev.EventID == "reject-this" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
		}
		for _, ev := range batch.Events {
			accepted <- ev
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	client := webhook.New(server.URL, func() (string, error) { return "test-token", nil }, time.Second, server.Client().Transport)
	for _, code := range []int32{http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		responseCode.Store(code)
		if _, err := dispatch(ctx, q, client, logger); err == nil {
			t.Fatalf("HTTP %d must leave events queued", code)
		}
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	q = openDeliveryQueue(t, path)
	responseCode.Store(0)
	if sent, err := dispatch(ctx, q, client, logger); err != nil || !sent {
		t.Fatalf("replay: sent=%v err=%v", sent, err)
	}
	select {
	case ev := <-accepted:
		if ev.Type != "heartbeat" || ev.Sequence != 1 || ev.Attributes["version"] != "test-version" {
			t.Fatalf("unexpected heartbeat: %+v", ev)
		}
	default:
		t.Fatal("heartbeat was not accepted")
	}
	if sent, err := dispatch(ctx, q, client, logger); err != nil || sent {
		t.Fatalf("queue should be empty: sent=%v err=%v", sent, err)
	}
	if status, err := q.Status(ctx); err != nil || status.Lost != 1 {
		t.Fatalf("expected one permanent rejection: %+v %v", status, err)
	}
}

func openDeliveryQueue(t *testing.T, path string) *spool.Queue {
	t.Helper()
	q, err := spool.Open(context.Background(), path, 1<<20, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.Close() })
	return q
}
