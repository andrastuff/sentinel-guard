// Package agent menjalankan collector, rules, notifikasi, dan (opsional)
// heartbeat + pengiriman webhook.
package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/alert"
	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/config"
	"github.com/andrastuff/sentinel-guard/internal/event"
	"github.com/andrastuff/sentinel-guard/internal/notify"
	"github.com/andrastuff/sentinel-guard/internal/rules"
	"github.com/andrastuff/sentinel-guard/internal/sink"
	"github.com/andrastuff/sentinel-guard/internal/spool"
	"github.com/andrastuff/sentinel-guard/internal/webhook"
)

const digestDaySource = "notify.digest_day"

func Run(ctx context.Context, cfg config.Config, version string, logger *slog.Logger) error {
	if err := os.MkdirAll(cfg.StateDir, 0700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	queue, err := spool.Open(ctx, filepath.Join(cfg.StateDir, "spool.db"), cfg.Spool.MaxBytes, cfg.Spool.MaxAge)
	if err != nil {
		return err
	}
	defer queue.Close()
	queue.StoreEvents = cfg.Webhook.Enabled()
	bootID, err := readBootID()
	if err != nil {
		return err
	}
	collectors, err := BuildCollectors(cfg)
	if err != nil {
		return err
	}
	senders, err := BuildSenders(cfg)
	if err != nil {
		return err
	}
	deadmanURL, err := cfg.Env.DeadmanURL()
	if err != nil {
		return err
	}
	sinkNames := make([]string, 0, len(senders))
	for _, s := range senders {
		sinkNames = append(sinkNames, s.Name())
	}
	if len(senders) == 0 && !cfg.Webhook.Enabled() {
		logger.Warn("no notification sink and no webhook configured: detections are only stored locally")
	}
	engine := BuildEngine(cfg, bootID)
	saved, err := queue.Cursor(ctx, rules.StateSource)
	if err != nil {
		return err
	}
	engine.Load(saved)
	health := newHealth()
	logger.Info("sentinel started", "version", version, "host", cfg.HostLabel, "collectors", len(collectors),
		"sinks", strings.Join(sinkNames, ","), "webhook", cfg.Webhook.Enabled(), "deadman", deadmanURL != "")

	var wg sync.WaitGroup
	start := func(fn func()) {
		wg.Add(1)
		go func() { defer wg.Done(); fn() }()
	}
	var commitMu sync.Mutex
	for _, c := range collectors {
		c := c
		health.set(c.Name(), nil)
		start(func() { runCollector(ctx, queue, engine, c, health, &commitMu, logger) })
	}
	for _, s := range senders {
		s := s
		start(func() { notify.Run(ctx, queue, s, cfg.Location, cfg.Notify.SendTimeout, logger) })
	}
	start(func() { runRollups(ctx, queue, engine, &commitMu, logger) })
	if cfg.Notify.DigestHour >= 0 {
		start(func() { runDigest(ctx, queue, cfg, sinkNames, &commitMu, logger) })
	}
	if deadmanURL != "" {
		dm := &sink.Deadman{URL: deadmanURL}
		start(func() { runDeadman(ctx, dm, cfg.Notify.DeadmanEvery, health, logger) })
	}
	if cfg.Webhook.Enabled() {
		client := webhook.New(cfg.Webhook.URL, cfg.Webhook.ReadBearerToken, cfg.Webhook.Timeout, nil)
		start(func() { runSender(ctx, queue, client, logger) })
		start(func() { runHeartbeat(ctx, queue, bootID, version, cfg.HeartbeatEvery, health, logger) })
	}
	<-ctx.Done()
	wg.Wait()
	return nil
}

func runCollector(ctx context.Context, q *spool.Queue, engine *rules.Engine, c collector.Collector, h *health, mu *sync.Mutex, logger *slog.Logger) {
	ticker := time.NewTicker(c.Every())
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := CollectOnce(ctx, q, engine, c, mu, time.Now()); err != nil && ctx.Err() == nil {
			h.set(c.Name(), err)
			logger.Warn("collector error", "collector", c.Name(), "error", err)
		} else {
			h.set(c.Name(), nil)
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

// CollectOnce menjalankan satu putaran collector dan menyimpan hasil, state
// cooldown, dan cursor collector dalam satu transaksi. Hasil parsial tetap
// disimpan walau collector melaporkan error (mis. satu file log tak terbaca).
func CollectOnce(ctx context.Context, q *spool.Queue, engine *rules.Engine, c collector.Collector, mu *sync.Mutex, now time.Time) error {
	source := "collector." + c.Name()
	state, err := q.Cursor(ctx, source)
	if err != nil {
		return err
	}
	obs, next, collectErr := c.Collect(ctx, state, now)
	mu.Lock()
	defer mu.Unlock()
	batch, err := engine.Decide(obs, now)
	if err != nil {
		return err
	}
	batch.Cursors = append(batch.Cursors, spool.Cursor{Source: source, Value: next})
	if err := q.Commit(ctx, batch, now); err != nil {
		return err
	}
	return collectErr
}

func runDigest(ctx context.Context, q *spool.Queue, cfg config.Config, sinks []string, mu *sync.Mutex, logger *slog.Logger) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		now := time.Now().In(cfg.Location)
		at := time.Date(now.Year(), now.Month(), now.Day(), cfg.Notify.DigestHour, cfg.Notify.DigestMinute, 0, 0, cfg.Location)
		if !now.Before(at) && now.Sub(at) < time.Hour {
			day := now.Format("2006-01-02")
			mu.Lock()
			last, _, err := q.Get(ctx, digestDaySource)
			if err == nil && last != day {
				var n int
				if n, err = q.FlushDigest(ctx, sinks, alert.RenderDigest(cfg.HostLabel, now), now); err == nil {
					err = q.Commit(ctx, spool.Batch{Cursors: []spool.Cursor{{Source: digestDaySource, Value: day}}}, now)
					logger.Info("daily digest queued", "rules", n)
				}
			}
			mu.Unlock()
			if err != nil {
				logger.Warn("daily digest failed", "error", err)
			}
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func runDeadman(ctx context.Context, dm *sink.Deadman, every time.Duration, h *health, logger *slog.Logger) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for ctx.Err() == nil {
		healthy, summary := h.summary()
		pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if err := dm.Ping(pctx, healthy, summary); err != nil && ctx.Err() == nil {
			logger.Warn("dead-man ping failed", "error", err)
		}
		cancel()
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func runHeartbeat(ctx context.Context, q *spool.Queue, bootID, version string, every time.Duration, h *health, logger *slog.Logger) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := enqueueHeartbeatWith(ctx, q, bootID, version, time.Now(), h.snapshot()); err != nil && ctx.Err() == nil {
			logger.Error("could not queue heartbeat", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

type health struct {
	mu sync.Mutex
	m  map[string]string
}

func newHealth() *health { return &health{m: map[string]string{"heartbeat": "ok"}} }

func (h *health) set(name string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil {
		h.m[name] = "ok"
		return
	}
	msg := err.Error()
	if len(msg) > 120 {
		msg = msg[:120]
	}
	h.m[name] = "error: " + msg
}

func (h *health) snapshot() map[string]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make(map[string]string, len(h.m))
	for k, v := range h.m {
		out[k] = v
	}
	return out
}

func (h *health) summary() (bool, string) {
	snap := h.snapshot()
	names := make([]string, 0, len(snap))
	for k := range snap {
		names = append(names, k)
	}
	sort.Strings(names)
	healthy := true
	var b strings.Builder
	for _, k := range names {
		if snap[k] != "ok" {
			healthy = false
		}
		fmt.Fprintf(&b, "%s=%s\n", k, snap[k])
	}
	return healthy, b.String()
}

func readBootID() (string, error) {
	if raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		if id := strings.TrimSpace(string(raw)); id != "" && len(id) <= 64 {
			return id, nil
		}
	}
	return randomID()
}

func randomID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("generate event identifier: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}

func enqueueHeartbeat(ctx context.Context, queue *spool.Queue, bootID, version string, now time.Time) error {
	return enqueueHeartbeatWith(ctx, queue, bootID, version, now, map[string]string{"heartbeat": "ok"})
}

func enqueueHeartbeatWith(ctx context.Context, queue *spool.Queue, bootID, version string, now time.Time, collectors map[string]string) error {
	status, err := queue.Status(ctx)
	if err != nil {
		return err
	}
	age := int64(0)
	if !status.Oldest.IsZero() {
		age = max(0, int64(now.Sub(status.Oldest)/time.Second))
	}
	id, err := randomID()
	if err != nil {
		return err
	}
	return queue.Enqueue(ctx, event.Event{
		SchemaVersion: event.SchemaVersion, EventID: id, Type: "heartbeat", RuleID: "agent.heartbeat",
		Severity: event.Info, OccurredAt: now.UTC(), BootID: bootID,
		Attributes: map[string]any{
			"version": version, "collectors": collectors,
			"oldest_queued_seconds": age, "lost_events_total": status.Lost,
		},
	}, nil, now)
}

// runRollups mengirim ringkasan "masih berlangsung" untuk jendela
// penggabungan yang berakhir.
func runRollups(ctx context.Context, q *spool.Queue, engine *rules.Engine, mu *sync.Mutex, logger *slog.Logger) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := time.Now()
		mu.Lock()
		batch, err := engine.Tick(now)
		if err == nil {
			err = q.Commit(ctx, batch, now)
		}
		mu.Unlock()
		if err != nil && ctx.Err() == nil {
			logger.Warn("rollup failed", "error", err)
		}
	}
}
