// Package spool stores events until the receiver accepts them.
package spool

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
	_ "modernc.org/sqlite"
)

const MaxEventBytes = 16 * 1024

type Queue struct {
	db       *sql.DB
	maxBytes int64
	maxAge   time.Duration
	// StoreEvents menentukan apakah event disimpan untuk webhook. Tanpa
	// penerima webhook, event tidak perlu diantrekan (hanya outbox/digest).
	StoreEvents bool
}

type Cursor struct {
	Source string
	Value  string
}

type Item struct {
	ID   string
	Body json.RawMessage
}

type Status struct {
	Oldest time.Time
	Lost   int64
}

const schema = `
CREATE TABLE IF NOT EXISTS pending (
    sequence INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, body BLOB NOT NULL,
    queued_at INTEGER NOT NULL, priority INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pending_dispatch ON pending (priority DESC, sequence);
CREATE INDEX IF NOT EXISTS pending_age ON pending (queued_at);
CREATE TABLE IF NOT EXISTS cursors (source TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS queue_state (
    id INTEGER PRIMARY KEY CHECK (id = 1), sequence INTEGER NOT NULL,
    lost INTEGER NOT NULL, active_bytes INTEGER NOT NULL
);
INSERT OR IGNORE INTO queue_state VALUES (1, 0, 0, 0);
CREATE TRIGGER IF NOT EXISTS pending_insert AFTER INSERT ON pending BEGIN
    UPDATE queue_state SET active_bytes = active_bytes + length(new.body);
END;
CREATE TRIGGER IF NOT EXISTS pending_delete AFTER DELETE ON pending BEGIN
    UPDATE queue_state SET active_bytes = active_bytes - length(old.body);
END;
PRAGMA user_version = 1;`

// schemaV2 menambah outbox notifikasi manusia (email/Telegram) dan digest
// harian. Terpisah dari pending agar ack webhook tidak memengaruhi notifikasi.
const schemaV2 = `
CREATE TABLE IF NOT EXISTS outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, sink TEXT NOT NULL, body BLOB NOT NULL,
    queued_at INTEGER NOT NULL, next_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS outbox_due ON outbox (sink, next_at, seq);
CREATE TABLE IF NOT EXISTS digest (
    rule_id TEXT PRIMARY KEY, count INTEGER NOT NULL, first_at INTEGER NOT NULL,
    last_at INTEGER NOT NULL, sample BLOB NOT NULL
);
PRAGMA user_version = 2;`

// schemaV3 menambah tabel history (ring-buffer berumur terbatas) agar perintah
// "sentinel recent" dapat memeriksa temuan terakhir meski notifikasi/webhook sudah ACK.
const schemaV3 = `
CREATE TABLE IF NOT EXISTS history (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    occurred_at INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    suppressed INTEGER NOT NULL DEFAULT 0,
    body BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS history_time ON history (occurred_at DESC, seq DESC);
CREATE INDEX IF NOT EXISTS history_sev ON history (severity, occurred_at DESC);
PRAGMA user_version = 3;`

func Open(ctx context.Context, path string, maxBytes int64, maxAge time.Duration) (*Queue, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	uri := url.URL{Scheme: "file", Path: filepath.ToSlash(absPath)}
	if !strings.HasPrefix(uri.Path, "/") {
		uri.Path = "/" + uri.Path
	}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := initialize(ctx, db); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize SQLite spool: %w", err)
	}
	return &Queue{db: db, maxBytes: maxBytes, maxAge: maxAge, StoreEvents: true}, nil
}

func initialize(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, "PRAGMA busy_timeout = 5000; PRAGMA synchronous = FULL; PRAGMA journal_size_limit = 4194304"); err != nil {
		return err
	}
	var mode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&mode); err != nil {
		return err
	}
	if mode != "wal" {
		return errors.New("spool requires WAL mode")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	switch version {
	case 0:
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		fallthrough
	case 1:
		if _, err := tx.ExecContext(ctx, schemaV2); err != nil {
			return err
		}
		fallthrough
	case 2:
		if _, err := tx.ExecContext(ctx, schemaV3); err != nil {
			return err
		}
	case 3:
	default:
		return fmt.Errorf("unsupported spool schema version %d", version)
	}
	return tx.Commit()
}

func (q *Queue) Close() error { return q.db.Close() }

// Enqueue persists the event and its collector cursor in the same transaction.
func (q *Queue) Enqueue(ctx context.Context, ev event.Event, cursor *Cursor, now time.Time) error {
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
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
	if cursor != nil {
		if _, err := tx.ExecContext(ctx, "INSERT INTO cursors VALUES (?, ?) ON CONFLICT(source) DO UPDATE SET value=excluded.value", cursor.Source, cursor.Value); err != nil {
			return err
		}
	}
	if err := q.prune(ctx, tx, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (q *Queue) Cursor(ctx context.Context, source string) (string, error) {
	var value string
	err := q.db.QueryRowContext(ctx, "SELECT value FROM cursors WHERE source = ?", source).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

// SetCursor memperbarui satu nilai cursor secara langsung.
func (q *Queue) SetCursor(ctx context.Context, source, value string) error {
	_, err := q.db.ExecContext(ctx,
		"INSERT INTO cursors VALUES (?, ?) ON CONFLICT(source) DO UPDATE SET value=excluded.value",
		source, value,
	)
	return err
}

func (q *Queue) prune(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if err := q.expire(ctx, tx, now); err != nil {
		return err
	}
	var bytes int64
	if err := tx.QueryRowContext(ctx, "SELECT active_bytes FROM queue_state").Scan(&bytes); err != nil || bytes <= q.maxBytes {
		return err
	}
	return countLoss(ctx, tx, `DELETE FROM pending WHERE sequence IN (
SELECT sequence FROM (
    SELECT sequence, SUM(length(body)) OVER (ORDER BY priority DESC, sequence DESC) AS retained
    FROM pending
) WHERE retained > ?)`, q.maxBytes)
}

func (q *Queue) expire(ctx context.Context, tx *sql.Tx, now time.Time) error {
	return countLoss(ctx, tx, "DELETE FROM pending WHERE queued_at <= ?", now.Add(-q.maxAge).UnixMilli())
}

func (q *Queue) store(ctx context.Context, tx *sql.Tx, ev event.Event, body []byte, now time.Time, priority int) error {
	if !q.StoreEvents {
		return nil
	}
	if int64(len(body)) > q.maxBytes {
		_, err := tx.ExecContext(ctx, "UPDATE queue_state SET lost = lost + 1")
		return err
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO pending VALUES (?, ?, ?, ?, ?)", ev.Sequence, ev.EventID, body, now.UnixMilli(), priority)
	return err
}

func countLoss(ctx context.Context, tx *sql.Tx, statement string, args ...any) error {
	result, err := tx.ExecContext(ctx, statement, args...)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil || count == 0 {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE queue_state SET lost = lost + ?", count)
	return err
}

func (q *Queue) Batch(ctx context.Context, limit int, now time.Time) ([]Item, error) {
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := q.expire(ctx, tx, now); err != nil {
		return nil, err
	}
	items, err := readBatch(ctx, tx, limit)
	if err != nil {
		return nil, err
	}
	return items, tx.Commit()
}

func readBatch(ctx context.Context, tx *sql.Tx, limit int) ([]Item, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id, body FROM pending ORDER BY priority DESC, sequence LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Item
	for rows.Next() {
		var item Item
		if err := rows.Scan(&item.ID, &item.Body); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (q *Queue) Ack(ctx context.Context, items []Item) error {
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, item := range items {
		if _, err := tx.ExecContext(ctx, "DELETE FROM pending WHERE id = ?", item.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (q *Queue) Reject(ctx context.Context, id string) error {
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := countLoss(ctx, tx, "DELETE FROM pending WHERE id = ?", id); err != nil {
		return err
	}
	return tx.Commit()
}

func (q *Queue) Status(ctx context.Context) (Status, error) {
	var oldest sql.NullInt64
	var status Status
	err := q.db.QueryRowContext(ctx, "SELECT (SELECT MIN(queued_at) FROM pending), lost FROM queue_state").Scan(&oldest, &status.Lost)
	if oldest.Valid {
		status.Oldest = time.UnixMilli(oldest.Int64)
	}
	return status, err
}
