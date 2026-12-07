package agent

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/spool"
	"github.com/andrastuff/sentinel-guard/internal/webhook"
)

const batchSize = 32

func runSender(ctx context.Context, queue *spool.Queue, client *webhook.Client, logger *slog.Logger) {
	backoff := time.Second
	for ctx.Err() == nil {
		sent, err := dispatch(ctx, queue, client, logger)
		if ctx.Err() != nil {
			return
		}
		delay := time.Second
		if err != nil {
			delay = backoff/2 + time.Duration(rand.Int64N(int64(backoff/2)+1))
			backoff = min(backoff*2, time.Minute)
			var failure *webhook.Failure
			if errors.As(err, &failure) {
				delay = max(delay, failure.RetryAfter)
			}
			logger.Warn("event delivery will retry", "error", err, "retry_in", delay)
		} else {
			backoff = time.Second
			if sent {
				continue
			}
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
}

func dispatch(ctx context.Context, queue *spool.Queue, client *webhook.Client, logger *slog.Logger) (bool, error) {
	items, err := queue.Batch(ctx, batchSize, time.Now())
	if err != nil || len(items) == 0 {
		return false, err
	}
	return true, deliver(ctx, queue, client, logger, items)
}

func deliver(ctx context.Context, queue *spool.Queue, client *webhook.Client, logger *slog.Logger, items []spool.Item) error {
	err := client.Send(ctx, items)
	if err == nil {
		return queue.Ack(ctx, items)
	}
	var failure *webhook.Failure
	if !errors.As(err, &failure) || !failure.InvalidPayload() {
		return err
	}
	if len(items) == 1 {
		if err := queue.Reject(ctx, items[0].ID); err != nil {
			return err
		}
		logger.Warn("receiver permanently rejected event", "event_id", items[0].ID, "http_status", failure.Status)
		return nil
	}
	middle := len(items) / 2
	if err := deliver(ctx, queue, client, logger, items[:middle]); err != nil {
		return err
	}
	return deliver(ctx, queue, client, logger, items[middle:])
}
