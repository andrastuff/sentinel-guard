package spool

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// HistoryMaxAge dan HistoryMaxRows menjaga ukuran tabel history tetap ringan
	// bagi server produksi meskipun daemon berjalan berbulan-bulan.
	HistoryMaxAge  = 14 * 24 * time.Hour
	HistoryMaxRows = 3000
	defaultLimit   = 50
	maxRecentLimit = 200
)

// HistoryEntry adalah satu temuan atau ringkasan rollup yang disimpan di tabel history.
type HistoryEntry struct {
	EventID    string
	OccurredAt time.Time
	RuleID     string
	Type       string
	Severity   string
	Title      string
	Suppressed int
	Body       []byte // alert.Alert JSON
}

// RecentFilter menyaring hasil pembacaan tabel history.
type RecentFilter struct {
	Since      time.Time
	Until      time.Time
	Severity   string // "", "info", "warn", "critical"
	RulePrefix string
	Limit      int
}

// RecentRuleSummary merangkum jumlah kemunculan per aturan pada rentang waktu yang diminta.
type RecentRuleSummary struct {
	RuleID     string    `json:"rule_id"`
	Severity   string    `json:"severity"`
	Alerts     int       `json:"alerts"`
	TotalHits  int       `json:"total_hits"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

// RecentItem adalah satu baris riwayat untuk manusia maupun AI agent.
type RecentItem struct {
	EventID    string          `json:"event_id"`
	OccurredAt time.Time       `json:"occurred_at"`
	RuleID     string          `json:"rule_id"`
	Type       string          `json:"type"`
	Severity   string          `json:"severity"`
	Title      string          `json:"title"`
	Suppressed int             `json:"suppressed,omitempty"`
	Rollup     bool            `json:"rollup,omitempty"`
	Attributes json.RawMessage `json:"attributes,omitempty"`
}

// RecentReport adalah hasil query read-only terhadap spool.db.
type RecentReport struct {
	PendingWebhook int                 `json:"pending_webhook"`
	PendingOutbox  int                 `json:"pending_outbox"`
	Summary        []RecentRuleSummary `json:"summary"`
	Items          []RecentItem        `json:"items"`
}

// OpenReadOnly membuka spool.db hanya-baca (tanpa membuat file baru atau menulis WAL).
// Mengembalikan os.ErrNotExist bila file database belum ada.
func OpenReadOnly(ctx context.Context, path string) (*Queue, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	uri := url.URL{Scheme: "file", Path: filepath.ToSlash(absPath), RawQuery: "mode=ro"}
	if !strings.HasPrefix(uri.Path, "/") {
		uri.Path = "/" + uri.Path
	}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, "PRAGMA busy_timeout = 3000; PRAGMA query_only = ON"); err != nil {
		db.Close()
		return nil, fmt.Errorf("open readonly spool: %w", err)
	}
	return &Queue{db: db}, nil
}

func (q *Queue) commitHistory(ctx context.Context, tx *sql.Tx, entries []HistoryEntry, now time.Time) error {
	if len(entries) == 0 {
		return nil
	}
	for _, h := range entries {
		body := h.Body
		if len(body) > MaxMessageBytes {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO history (event_id, occurred_at, rule_id, type, severity, title, suppressed, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			h.EventID, h.OccurredAt.UnixMilli(), h.RuleID, h.Type, h.Severity, h.Title, h.Suppressed, body,
		); err != nil {
			return err
		}
	}
	cutoff := now.Add(-HistoryMaxAge).UnixMilli()
	if _, err := tx.ExecContext(ctx, `DELETE FROM history WHERE occurred_at <= ?`, cutoff); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM history WHERE seq NOT IN (SELECT seq FROM history ORDER BY seq DESC LIMIT ?)`, HistoryMaxRows)
	return err
}

// Recent membaca ringkasan dan daftar temuan terbaru dari tabel history.
// Aman dipanggil pada database versi lama (v1/v2) sebelum migrasi v3: mengembalikan hasil kosong.
func (q *Queue) Recent(ctx context.Context, f RecentFilter) (RecentReport, error) {
	var rep RecentReport
	_ = q.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pending`).Scan(&rep.PendingWebhook)
	_ = q.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox`).Scan(&rep.PendingOutbox)

	var table string
	err := q.db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name='history'`).Scan(&table)
	if errors.Is(err, sql.ErrNoRows) {
		return rep, nil
	}
	if err != nil {
		return rep, err
	}

	limit := f.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > maxRecentLimit {
		limit = maxRecentLimit
	}
	where, args := buildRecentWhere(f)

	sumSQL := `SELECT rule_id, severity, COUNT(*), COALESCE(SUM(CASE WHEN type='rollup' THEN suppressed ELSE 1 END), 0), MAX(occurred_at)
		FROM history` + where + ` GROUP BY rule_id, severity ORDER BY MAX(occurred_at) DESC, rule_id ASC`
	srows, err := q.db.QueryContext(ctx, sumSQL, args...)
	if err != nil {
		return rep, err
	}
	defer srows.Close()
	for srows.Next() {
		var r RecentRuleSummary
		var lastMs int64
		if err := srows.Scan(&r.RuleID, &r.Severity, &r.Alerts, &r.TotalHits, &lastMs); err != nil {
			return rep, err
		}
		r.LastSeenAt = time.UnixMilli(lastMs)
		rep.Summary = append(rep.Summary, r)
	}
	if err := srows.Err(); err != nil {
		return rep, err
	}

	itemArgs := append(append([]any{}, args...), limit)
	itemSQL := `SELECT event_id, occurred_at, rule_id, type, severity, title, suppressed, body
		FROM history` + where + ` ORDER BY occurred_at DESC, seq DESC LIMIT ?`
	irows, err := q.db.QueryContext(ctx, itemSQL, itemArgs...)
	if err != nil {
		return rep, err
	}
	defer irows.Close()
	for irows.Next() {
		var it RecentItem
		var tsMs int64
		var raw []byte
		if err := irows.Scan(&it.EventID, &tsMs, &it.RuleID, &it.Type, &it.Severity, &it.Title, &it.Suppressed, &raw); err != nil {
			return rep, err
		}
		it.OccurredAt = time.UnixMilli(tsMs)
		it.Rollup = it.Type == "rollup"
		var parsed struct {
			Attributes json.RawMessage `json:"attributes"`
		}
		if json.Unmarshal(raw, &parsed) == nil && len(parsed.Attributes) > 0 && string(parsed.Attributes) != "null" {
			it.Attributes = parsed.Attributes
		}
		rep.Items = append(rep.Items, it)
	}
	return rep, irows.Err()
}

func buildRecentWhere(f RecentFilter) (string, []any) {
	var clauses []string
	var args []any
	if !f.Since.IsZero() {
		clauses = append(clauses, "occurred_at >= ?")
		args = append(args, f.Since.UnixMilli())
	}
	if !f.Until.IsZero() {
		clauses = append(clauses, "occurred_at <= ?")
		args = append(args, f.Until.UnixMilli())
	}
	switch strings.ToLower(strings.TrimSpace(f.Severity)) {
	case "critical":
		clauses = append(clauses, "severity = 'critical'")
	case "warn":
		clauses = append(clauses, "severity IN ('warn', 'critical')")
	case "info":
		clauses = append(clauses, "severity IN ('info', 'warn', 'critical')")
	}
	if p := strings.TrimSpace(f.RulePrefix); p != "" {
		clauses = append(clauses, `rule_id LIKE ? ESCAPE '\'`)
		args = append(args, escapeSQLiteLike(p)+"%")
	}
	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func escapeSQLiteLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}
