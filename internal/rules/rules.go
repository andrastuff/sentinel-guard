// Package rules memutuskan nasib observasi collector: severity akhir
// (override per rule), cooldown/dedup, notifikasi segera atau digest harian.
package rules

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/alert"
	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/event"
	"github.com/andrastuff/sentinel-guard/internal/spool"
)

// StateSource adalah kunci cursor tempat state cooldown disimpan.
const StateSource = "rules.cooldown"

const maxCooldownKeys = 5000

var rank = map[event.Severity]int{event.Info: 0, event.Warn: 1, event.Critical: 2}

type Engine struct {
	Host      string
	BootID    string
	MinNotify event.Severity
	Cooldown  time.Duration
	Overrides map[string]string
	Sinks     []string

	mu    sync.Mutex
	state map[string]*cool
}

type cool struct {
	Until      time.Time `json:"u"`
	Suppressed int       `json:"s"`
}

// Load memulihkan state cooldown dari cursor tersimpan.
func (e *Engine) Load(raw string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.state = map[string]*cool{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &e.state)
	}
}

// Decide mengubah observasi menjadi batch spool (tanpa cursor collector).
// Cursor state cooldown ikut dikembalikan agar disimpan atomik.
func (e *Engine) Decide(obs []collector.Observation, now time.Time) (spool.Batch, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state == nil {
		e.state = map[string]*cool{}
	}
	var b spool.Batch
	for _, o := range obs {
		sev := o.Severity
		if override, ok := e.Overrides[o.RuleID]; ok {
			if override == "off" {
				continue
			}
			sev = event.Severity(override)
		}
		id, err := randomID()
		if err != nil {
			return spool.Batch{}, err
		}
		attrs := o.Attributes
		if attrs == nil {
			attrs = map[string]any{}
		}
		title := collector.Clean(o.Title, 200)
		ev := event.Event{
			SchemaVersion: event.SchemaVersion, EventID: id, Type: o.Type, RuleID: o.RuleID, RuleVersion: 1,
			Severity: sev, OccurredAt: now.UTC(), BootID: e.BootID,
			Attributes: withTitle(attrs, title),
		}
		if raw, err := json.Marshal(ev); err != nil || len(raw) > spool.MaxEventBytes-512 {
			// Event raksasa akan menggagalkan seluruh batch dan membuat cursor macet.
			attrs = map[string]any{"note": "atribut dipotong karena terlalu besar"}
			ev.Attributes = withTitle(attrs, title)
		}
		b.Events = append(b.Events, ev)
		a := alert.Alert{
			Host: e.Host, EventID: id, RuleID: o.RuleID, Type: o.Type, Severity: string(sev),
			Title: title, OccurredAt: now, Attributes: attrs,
		}
		if rank[sev] < rank[e.MinNotify] {
			sample, _ := json.Marshal(a)
			b.Digest = append(b.Digest, spool.DigestEntry{RuleID: o.RuleID, Sample: sample})
			continue
		}
		key := o.Key
		if key == "" {
			key = o.RuleID
		}
		if c := e.state[key]; c != nil && now.Before(c.Until) {
			c.Suppressed++
			continue
		} else if c != nil {
			a.Suppressed = c.Suppressed
		}
		e.state[key] = &cool{Until: now.Add(e.Cooldown)}
		body, err := json.Marshal(alert.Envelope{Kind: "alert", Alert: &a})
		if err != nil {
			return spool.Batch{}, err
		}
		if len(body) > spool.MaxMessageBytes {
			a.Attributes = map[string]any{"note": "atribut dipotong karena terlalu besar"}
			if body, err = json.Marshal(alert.Envelope{Kind: "alert", Alert: &a}); err != nil {
				return spool.Batch{}, err
			}
		}
		for _, sink := range e.Sinks {
			b.Outbox = append(b.Outbox, spool.Message{Sink: sink, Body: body})
		}
	}
	e.prune(now)
	raw, err := json.Marshal(e.state)
	if err != nil {
		return spool.Batch{}, err
	}
	b.Cursors = append(b.Cursors, spool.Cursor{Source: StateSource, Value: string(raw)})
	return b, nil
}

// prune membuang entri kedaluwarsa. Entri dengan kejadian tertahan disimpan
// sampai 24 jam agar jumlahnya bisa dilaporkan pada alert berikutnya.
func (e *Engine) prune(now time.Time) {
	for k, c := range e.state {
		if now.After(c.Until) && (c.Suppressed == 0 || now.Sub(c.Until) > 24*time.Hour) {
			delete(e.state, k)
		}
	}
	for k := range e.state {
		if len(e.state) <= maxCooldownKeys {
			break
		}
		delete(e.state, k)
	}
}

func withTitle(attrs map[string]any, title string) map[string]any {
	out := make(map[string]any, len(attrs)+1)
	for k, v := range attrs {
		out[k] = v
	}
	out["title"] = title
	return out
}

func randomID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}
