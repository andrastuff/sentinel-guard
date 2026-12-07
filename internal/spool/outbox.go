package spool

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

// MaxMessageBytes membatasi satu pesan notifikasi di outbox.
const MaxMessageBytes = 16 * 1024

// Message adalah satu notifikasi untuk sink manusia (email, telegram).
type Message struct {
	Sink string
	Body []byte
	// NotBefore menunda pengiriman (mis. alert warn dikumpulkan dulu). Nol = segera.
	NotBefore time.Time
}

// DigestEntry menambah hitungan observasi info ke ringkasan harian.
type DigestEntry struct {
	RuleID string
	Sample []byte
}

// Batch adalah hasil satu putaran collector yang disimpan secara atomik:
// event (untuk webhook), notifikasi, digest, history, dan cursor collector.
type Batch struct {
	Events  []event.Event
	Outbox  []Message
	Digest  []DigestEntry
	History []HistoryEntry
	Cursors []Cursor
}

type OutboxItem struct {
	Seq      int64
	Body     []byte
	Attempts int
	QueuedAt time.Time
}

type DigestRow struct {
	RuleID  string
	Count   int64
	FirstAt time.Time
	LastAt  time.Time
	Sample  json.RawMessage
}

// Commit menyimpan seluruh batch dalam satu transaksi. Bila gagal, cursor
// collector tidak maju sehingga data yang sama dibaca ulang pada putaran berikut.
func (q *Queue) Commit(ctx context.Context, b Batch, now time.Time) error {
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, ev := range b.Events {
		if err := tx.QueryRowContext(ctx, "UPDATE queue_state SET sequence = sequence + 1 RETURNING sequence").Scan(&ev.Sequence); err != nil {
			return err
		}
		body, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if len(body) > MaxEventBytes {
			return errors.New("event exceeds spool size limit")
		}
		priority := 1
		if ev.Type == "heartbeat" {
			priority = 0
		}
		if err := q.store(ctx, tx, ev, body, now, priority); err != nil {
			return err
		}
	}
	for _, m := range b.Outbox {
		if len(m.Body) > MaxMessageBytes {
			return errors.New("notification exceeds outbox size limit")
		}
		next := now
		if m.NotBefore.After(now) {
			next = m.NotBefore
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO outbox (sink, body, queued_at, next_at) VALUES (?, ?, ?, ?)",
			m.Sink, m.Body, now.UnixMilli(), next.UnixMilli()); err != nil {
			return err
		}
	}
	for _, d := range b.Digest {
		if len(d.Sample) > MaxMessageBytes {
			d.Sample = d.Sample[:0]
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO digest VALUES (?, 1, ?, ?, ?)
ON CONFLICT(rule_id) DO UPDATE SET count = count + 1, last_at = excluded.last_at, sample = excluded.sample`,
			d.RuleID, now.UnixMilli(), now.UnixMilli(), d.Sample); err != nil {
			return err
		}
	}
	if err := q.commitHistory(ctx, tx, b.History, now); err != nil {
		return err
	}
	for _, c := range b.Cursors {
		if _, err := tx.ExecContext(ctx, "INSERT INTO cursors VALUES (?, ?) ON CONFLICT(source) DO UPDATE SET value=excluded.value", c.Source, c.Value); err != nil {
			return err
		}
	}
	if len(b.Events) > 0 {
		if err := q.prune(ctx, tx, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// OutboxDue mengambil pesan yang sudah waktunya dikirim untuk satu sink.
func (q *Queue) OutboxDue(ctx context.Context, sink string, limit int, now time.Time) ([]OutboxItem, error) {
	if _, err := q.db.ExecContext(ctx, "DELETE FROM outbox WHERE queued_at <= ?", now.Add(-q.maxAge).UnixMilli()); err != nil {
		return nil, err
	}
	rows, err := q.db.QueryContext(ctx,
		"SELECT seq, body, attempts, queued_at FROM outbox WHERE sink = ? AND next_at <= ? ORDER BY seq LIMIT ?",
		sink, now.UnixMilli(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []OutboxItem
	for rows.Next() {
		var it OutboxItem
		var queued int64
		if err := rows.Scan(&it.Seq, &it.Body, &it.Attempts, &queued); err != nil {
			return nil, err
		}
		it.QueuedAt = time.UnixMilli(queued)
		items = append(items, it)
	}
	return items, rows.Err()
}

// OutboxAck menghapus pesan yang sudah terkirim.
func (q *Queue) OutboxAck(ctx context.Context, items []OutboxItem) error {
	return q.outboxUpdate(ctx, items, "DELETE FROM outbox WHERE seq = ?")
}

// OutboxRetry menjadwalkan ulang pesan yang gagal dikirim.
func (q *Queue) OutboxRetry(ctx context.Context, items []OutboxItem, next time.Time) error {
	return q.outboxUpdate(ctx, items, "UPDATE outbox SET attempts = attempts + 1, next_at = ? WHERE seq = ?", next.UnixMilli())
}

func (q *Queue) outboxUpdate(ctx context.Context, items []OutboxItem, statement string, prefix ...any) error {
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, it := range items {
		if _, err := tx.ExecContext(ctx, statement, append(append([]any{}, prefix...), it.Seq)...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// FlushDigest memindahkan seluruh isi digest menjadi pesan outbox untuk tiap
// sink secara atomik. render menerima baris digest dan mengembalikan body.
func (q *Queue) FlushDigest(ctx context.Context, sinks []string, render func([]DigestRow) ([]byte, error), now time.Time) (int, error) {
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "SELECT rule_id, count, first_at, last_at, sample FROM digest ORDER BY count DESC")
	if err != nil {
		return 0, err
	}
	var entries []DigestRow
	for rows.Next() {
		var r DigestRow
		var first, last int64
		var sample []byte
		if err := rows.Scan(&r.RuleID, &r.Count, &first, &last, &sample); err != nil {
			rows.Close()
			return 0, err
		}
		r.FirstAt, r.LastAt = time.UnixMilli(first), time.UnixMilli(last)
		if json.Valid(sample) {
			r.Sample = sample
		}
		entries = append(entries, r)
	}
	rows.Close()
	if len(entries) == 0 {
		return 0, tx.Commit()
	}
	body, err := render(entries)
	if err != nil {
		return 0, err
	}
	if len(body) > MaxMessageBytes {
		return 0, errors.New("digest exceeds outbox size limit")
	}
	for _, sink := range sinks {
		if _, err := tx.ExecContext(ctx, "INSERT INTO outbox (sink, body, queued_at, next_at) VALUES (?, ?, ?, ?)",
			sink, body, now.UnixMilli(), now.UnixMilli()); err != nil {
			return 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM digest"); err != nil {
		return 0, err
	}
	return len(entries), tx.Commit()
}

// Get membaca nilai state sembarang (mis. cooldown, jadwal digest).
func (q *Queue) Get(ctx context.Context, source string) (string, bool, error) {
	var value string
	err := q.db.QueryRowContext(ctx, "SELECT value FROM cursors WHERE source = ?", source).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return value, err == nil, err
}
