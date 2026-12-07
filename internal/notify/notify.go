// Package notify mengosongkan outbox ke sink manusia (email, Telegram).
package notify

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/alert"
	"github.com/andrastuff/sentinel-guard/internal/sink"
	"github.com/andrastuff/sentinel-guard/internal/spool"
)

const (
	pollEvery   = 5 * time.Second
	batchLimit  = 50
	baseBackoff = 30 * time.Second
	maxBackoff  = 30 * time.Minute
)

// Run mengirim isi outbox untuk satu sink sampai ctx selesai.
func Run(ctx context.Context, q *spool.Queue, s sink.Sender, loc *time.Location, timeout time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(pollEvery)
	defer ticker.Stop()
	for ctx.Err() == nil {
		for ctx.Err() == nil {
			sent, err := DeliverOnce(ctx, q, s, loc, timeout, time.Now())
			if err != nil {
				logger.Warn("notification delivery failed, will retry", "sink", s.Name(), "error", err)
			}
			if sent < batchLimit || err != nil {
				break
			}
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

// DeliverOnce mengirim pesan yang jatuh tempo: semua alert digabung menjadi satu
// pesan, digest dan pesan uji dikirim terpisah. Mengembalikan jumlah item yang diproses.
func DeliverOnce(ctx context.Context, q *spool.Queue, s sink.Sender, loc *time.Location, timeout time.Duration, now time.Time) (int, error) {
	items, err := q.OutboxDue(ctx, s.Name(), batchLimit, now)
	if err != nil || len(items) == 0 {
		return 0, err
	}
	var alertItems, bad []spool.OutboxItem
	var alerts []alert.Alert
	type single struct {
		item          spool.OutboxItem
		subject, body string
	}
	var singles []single
	for _, it := range items {
		var env alert.Envelope
		if json.Unmarshal(it.Body, &env) != nil {
			bad = append(bad, it)
			continue
		}
		switch {
		case env.Kind == "alert" && env.Alert != nil:
			alertItems = append(alertItems, it)
			alerts = append(alerts, *env.Alert)
		case env.Kind == "digest" && env.Digest != nil:
			subj, body := alert.FormatDigest(*env.Digest, loc)
			singles = append(singles, single{it, subj, body})
		case env.Kind == "test" && env.Alert != nil:
			subj, body := alert.FormatAlerts([]alert.Alert{*env.Alert}, loc)
			singles = append(singles, single{it, "[TEST] " + subj, body})
		default:
			bad = append(bad, it)
		}
	}
	if len(bad) > 0 {
		if err := q.OutboxAck(ctx, bad); err != nil {
			return 0, err
		}
	}
	var firstErr error
	send := func(group []spool.OutboxItem, subject, body string) {
		sctx, cancel := context.WithTimeout(ctx, timeout)
		err := s.Send(sctx, subject, body)
		cancel()
		if err == nil {
			err = q.OutboxAck(ctx, group)
		} else {
			if firstErr == nil {
				firstErr = err
			}
			err = q.OutboxRetry(ctx, group, now.Add(backoff(group)))
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if len(alerts) > 0 {
		subject, body := alert.FormatAlerts(alerts, loc)
		send(alertItems, subject, body)
	}
	for _, sg := range singles {
		send([]spool.OutboxItem{sg.item}, sg.subject, sg.body)
	}
	return len(items), firstErr
}

func backoff(items []spool.OutboxItem) time.Duration {
	attempts := 0
	for _, it := range items {
		attempts = max(attempts, it.Attempts)
	}
	d := baseBackoff
	for i := 0; i < attempts && d < maxBackoff; i++ {
		d *= 2
	}
	return min(d, maxBackoff)
}
