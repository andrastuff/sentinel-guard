// Package rules memutuskan nasib observasi collector: severity akhir
// (override per rule), rute ke saluran, penggabungan (cooldown + ringkasan
// berkala), mode senyap, dan pencatatan ke ringkasan harian.
package rules

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/alert"
	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/event"
	"github.com/andrastuff/sentinel-guard/internal/spool"
)

// StateSource adalah kunci cursor tempat state penggabungan disimpan.
const StateSource = "rules.cooldown"

const (
	maxCooldownKeys = 5000
	maxTrackedIPs   = 20
)

var rank = map[event.Severity]int{event.Info: 0, event.Warn: 1, event.Critical: 2}

// Route menentukan saluran untuk satu severity. Digest = hanya masuk ringkasan.
type Route struct {
	Channels []string
	Digest   bool
}

// Silence adalah mode senyap aktif (mis. saat deploy).
type Silence struct {
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
}

type Engine struct {
	Host      string
	BootID    string
	Routes    map[event.Severity]Route
	WarnDelay time.Duration
	Cooldown  time.Duration
	Overrides map[string]string
	// Realtime: aturan yang kejadian pertamanya dikirim saat itu juga ke semua
	// saluran (AllChannels), apa pun tingkat, mode, dan mode senyapnya.
	// Pengulangan tetap digabung dan dirangkum sesuai tingkatnya.
	Realtime    map[string]bool
	AllChannels []string
	// Silenced mengembalikan mode senyap yang sedang aktif, bila ada.
	Silenced func(now time.Time) (Silence, bool)

	mu    sync.Mutex
	state map[string]*cool
}

// cool adalah satu jendela penggabungan untuk satu kunci dedup.
type cool struct {
	Until      time.Time      `json:"u"`
	Suppressed int            `json:"s"`
	RuleID     string         `json:"r,omitempty"`
	Severity   string         `json:"v,omitempty"`
	Title      string         `json:"t,omitempty"`
	First      time.Time      `json:"f,omitempty"`
	Last       time.Time      `json:"l,omitempty"`
	IPs        map[string]int `json:"i,omitempty"`
}

// Load memulihkan state penggabungan dari cursor tersimpan.
func (e *Engine) Load(raw string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.state = map[string]*cool{}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &e.state)
	}
	for k, c := range e.state {
		if c == nil {
			delete(e.state, k)
			continue
		}
		if ov, ok := e.Overrides[c.RuleID]; ok {
			if ov == "off" {
				delete(e.state, k)
			} else if ov != "" {
				c.Severity = ov
			}
		}
	}
}

// Decide mengubah observasi menjadi batch spool (tanpa cursor collector).
// State penggabungan ikut dikembalikan sebagai cursor agar disimpan atomik.
func (e *Engine) Decide(obs []collector.Observation, now time.Time) (spool.Batch, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state == nil {
		e.state = map[string]*cool{}
	}
	silence, silenced := Silence{}, false
	if e.Silenced != nil {
		silence, silenced = e.Silenced(now)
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
		// Semua kejadian dihitung di ringkasan harian, termasuk yang sudah dikirim.
		sample, _ := json.Marshal(a)
		b.Digest = append(b.Digest, spool.DigestEntry{RuleID: o.RuleID, Sample: sample})

		realtime := sev == event.Critical || e.Realtime[o.RuleID]
		route := e.Routes[sev]
		if realtime && sev != event.Critical {
			route = Route{Channels: e.AllChannels}
		}
		if silenced {
			a.Attributes = withValue(attrs, "mode_senyap", silence.Reason)
		}
		key := o.Key
		if key == "" {
			key = o.RuleID
		}
		if c := e.state[key]; c != nil && now.Before(c.Until) {
			c.Suppressed++
			c.Last, c.Title = now, title
			if ov, hasOv := e.Overrides[o.RuleID]; hasOv && ov != "" {
				c.Severity = string(sev)
			} else if c.Severity == "" {
				c.Severity = string(sev)
			} else {
				c.Severity = string(maxSeverity(event.Severity(c.Severity), sev))
			}
			trackIP(c, attrs)
			continue
		}
		e.state[key] = &cool{Until: now.Add(e.Cooldown), RuleID: o.RuleID, Severity: string(sev), Title: title, First: now, Last: now}
		if entry, ok := toHistoryEntry(a); ok {
			b.History = append(b.History, entry)
		}
		if silenced && !realtime {
			continue // mode senyap: hanya ringkasan harian & riwayat lokal
		}
		if len(route.Channels) == 0 {
			continue
		}
		msgs, err := e.messages(a, route, now, realtime)
		if err != nil {
			return spool.Batch{}, err
		}
		b.Outbox = append(b.Outbox, msgs...)
	}
	e.prune(now)
	return b, e.appendState(&b)
}

// Tick mengirim ringkasan untuk jendela penggabungan yang berakhir dengan
// kejadian tertahan: "masih berlangsung: +N kejadian, IP teratas ...".
// Aktivitas yang terus berlanjut menghasilkan paling banyak satu pesan per
// kunci per SENTINEL_COOLDOWN.
func (e *Engine) Tick(now time.Time) (spool.Batch, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var b spool.Batch
	keys := make([]string, 0, len(e.state))
	for k := range e.state {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		c := e.state[key]
		if now.Before(c.Until) || c.Suppressed == 0 {
			continue
		}
		sev := event.Severity(c.Severity)
		if ov, hasOv := e.Overrides[c.RuleID]; hasOv {
			if ov == "off" {
				delete(e.state, key)
				continue
			}
			if ov != "" {
				sev = event.Severity(ov)
			}
		}
		if sev == "" {
			sev = event.Info
		}
		route := e.Routes[sev]
		attrs := map[string]any{
			"kejadian_tertahan": c.Suppressed,
			"sejak":             c.First.UTC().Format(time.RFC3339),
			"terakhir":          c.Last.UTC().Format(time.RFC3339),
		}
		if len(c.IPs) > 0 {
			attrs["ip_teratas"] = topIPs(c.IPs, 5)
		}
		id, err := randomID()
		if err != nil {
			return spool.Batch{}, err
		}
		a := alert.Alert{
			Host: e.Host, EventID: id, RuleID: c.RuleID, Type: "rollup", Severity: string(sev),
			Title:      collector.Clean(fmt.Sprintf("Masih berlangsung (+%d): %s", c.Suppressed, c.Title), 200),
			OccurredAt: now, Attributes: attrs, Suppressed: c.Suppressed, Rollup: true,
		}
		// Jendela baru: kosongkan severity agar jendela berikutnya memakai tingkat terbaru.
		e.state[key] = &cool{Until: now.Add(e.Cooldown), RuleID: c.RuleID, Title: c.Title, First: now, Last: now}
		if entry, ok := toHistoryEntry(a); ok {
			b.History = append(b.History, entry)
		}
		if len(route.Channels) == 0 {
			continue
		}
		msgs, err := e.messages(a, route, now, sev == event.Critical)
		if err != nil {
			return spool.Batch{}, err
		}
		b.Outbox = append(b.Outbox, msgs...)
	}
	e.prune(now)
	return b, e.appendState(&b)
}

// messages membuat pesan outbox. Warn yang tidak realtime ditampung ke jendela
// jam yang tetap (mis. :00, :05, :10 untuk jeda 5m), sehingga paling banyak
// satu pesan warn per jendela per saluran.
func (e *Engine) messages(a alert.Alert, route Route, now time.Time, immediate bool) ([]spool.Message, error) {
	body, err := json.Marshal(alert.Envelope{Kind: "alert", Alert: &a})
	if err != nil {
		return nil, err
	}
	if len(body) > spool.MaxMessageBytes {
		a.Attributes = map[string]any{"note": "atribut dipotong karena terlalu besar"}
		if body, err = json.Marshal(alert.Envelope{Kind: "alert", Alert: &a}); err != nil {
			return nil, err
		}
	}
	var notBefore time.Time
	if !immediate && a.Severity == string(event.Warn) && e.WarnDelay > 0 {
		notBefore = now.Truncate(e.WarnDelay).Add(e.WarnDelay)
	}
	out := make([]spool.Message, 0, len(route.Channels))
	for _, ch := range route.Channels {
		out = append(out, spool.Message{Sink: ch, Body: body, NotBefore: notBefore})
	}
	return out, nil
}

func (e *Engine) appendState(b *spool.Batch) error {
	raw, err := json.Marshal(e.state)
	if err != nil {
		return err
	}
	b.Cursors = append(b.Cursors, spool.Cursor{Source: StateSource, Value: string(raw)})
	return nil
}

// prune membuang jendela yang sudah berakhir tanpa kejadian tertahan.
// Jendela dengan kejadian tertahan dibiarkan sampai Tick melaporkannya.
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

func trackIP(c *cool, attrs map[string]any) {
	ip, _ := attrs["ip"].(string)
	if ip == "" {
		return
	}
	if c.IPs == nil {
		c.IPs = map[string]int{}
	}
	if _, ok := c.IPs[ip]; ok || len(c.IPs) < maxTrackedIPs {
		c.IPs[ip]++
	}
}

func topIPs(m map[string]int, n int) []string {
	type kv struct {
		ip string
		n  int
	}
	list := make([]kv, 0, len(m))
	for ip, c := range m {
		list = append(list, kv{ip, c})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].n != list[j].n {
			return list[i].n > list[j].n
		}
		return list[i].ip < list[j].ip
	})
	var out []string
	for i := 0; i < len(list) && i < n; i++ {
		out = append(out, fmt.Sprintf("%s (%d)", list[i].ip, list[i].n))
	}
	return out
}

func maxSeverity(a, b event.Severity) event.Severity {
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func withTitle(attrs map[string]any, title string) map[string]any {
	return withValue(attrs, "title", title)
}

func withValue(attrs map[string]any, key string, value any) map[string]any {
	out := make(map[string]any, len(attrs)+1)
	for k, v := range attrs {
		out[k] = v
	}
	out[key] = value
	return out
}

func toHistoryEntry(a alert.Alert) (spool.HistoryEntry, bool) {
	body, err := json.Marshal(a)
	if err != nil {
		return spool.HistoryEntry{}, false
	}
	if len(body) > spool.MaxMessageBytes {
		a.Attributes = map[string]any{"note": "atribut dipotong karena terlalu besar"}
		if body, err = json.Marshal(a); err != nil || len(body) > spool.MaxMessageBytes {
			return spool.HistoryEntry{}, false
		}
	}
	return spool.HistoryEntry{
		EventID:    a.EventID,
		OccurredAt: a.OccurredAt,
		RuleID:     a.RuleID,
		Type:       a.Type,
		Severity:   a.Severity,
		Title:      a.Title,
		Suppressed: a.Suppressed,
		Body:       body,
	}, true
}

func randomID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}
