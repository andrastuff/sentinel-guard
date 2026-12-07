// Package alert mendefinisikan isi outbox notifikasi manusia dan cara
// memformatnya menjadi subjek + teks (email/Telegram).
package alert

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/spool"
)

// Envelope adalah body JSON di outbox.
type Envelope struct {
	Kind   string  `json:"kind"` // "alert" | "digest" | "test"
	Alert  *Alert  `json:"alert,omitempty"`
	Digest *Digest `json:"digest,omitempty"`
}

type Alert struct {
	Host       string         `json:"host"`
	EventID    string         `json:"event_id"`
	RuleID     string         `json:"rule_id"`
	Type       string         `json:"type"`
	Severity   string         `json:"severity"`
	Title      string         `json:"title"`
	OccurredAt time.Time      `json:"occurred_at"`
	Attributes map[string]any `json:"attributes,omitempty"`
	// Suppressed: jumlah kejadian serupa yang digabung ke pesan ini.
	Suppressed int `json:"suppressed,omitempty"`
	// Rollup: pesan ringkasan akhir jendela penggabungan ("masih berlangsung").
	Rollup bool `json:"rollup,omitempty"`
}

type DigestLine struct {
	RuleID string          `json:"rule_id"`
	Count  int64           `json:"count"`
	First  time.Time       `json:"first"`
	Last   time.Time       `json:"last"`
	Sample json.RawMessage `json:"sample,omitempty"`
}

type Digest struct {
	Host  string       `json:"host"`
	At    time.Time    `json:"at"`
	Lines []DigestLine `json:"lines"`
}

var rank = map[string]int{"info": 0, "warn": 1, "critical": 2}

const footer = "\n--\nDikirim otomatis oleh Sentinel Guard. Detail di atas dikutip apa adanya dari log server; URL, perintah, atau nama di dalamnya bisa saja dibuat penyerang, jadi periksa langsung di server sebelum bertindak.\n"

// RenderDigest mengubah baris digest menjadi body outbox.
func RenderDigest(host string, now time.Time) func([]spool.DigestRow) ([]byte, error) {
	return func(rows []spool.DigestRow) ([]byte, error) {
		d := &Digest{Host: host, At: now}
		for _, r := range rows {
			d.Lines = append(d.Lines, DigestLine{RuleID: r.RuleID, Count: r.Count, First: r.FirstAt, Last: r.LastAt, Sample: r.Sample})
		}
		body, err := json.Marshal(Envelope{Kind: "digest", Digest: d})
		for err == nil && len(body) > spool.MaxMessageBytes && len(d.Lines) > 0 {
			for i := range d.Lines {
				d.Lines[i].Sample = nil
			}
			if b, e := json.Marshal(Envelope{Kind: "digest", Digest: d}); e == nil && len(b) <= spool.MaxMessageBytes {
				return b, nil
			}
			d.Lines = d.Lines[:len(d.Lines)/2]
			body, err = json.Marshal(Envelope{Kind: "digest", Digest: d})
		}
		return body, err
	}
}

var marker = map[string]string{"critical": "🔴", "warn": "🟠", "info": "🔵"}

// FormatAlerts menggabungkan beberapa alert menjadi satu pesan teks polos
// yang sama untuk email dan Telegram.
func FormatAlerts(alerts []Alert, loc *time.Location) (subject, body string) {
	sort.SliceStable(alerts, func(i, j int) bool { return rank[alerts[i].Severity] > rank[alerts[j].Severity] })
	host := alerts[0].Host
	counts := map[string]int{}
	for _, a := range alerts {
		counts[a.Severity]++
	}
	top := strings.ToUpper(alerts[0].Severity)
	if len(alerts) == 1 {
		subject = fmt.Sprintf("[Sentinel][%s] %s: %s", top, host, alerts[0].Title)
	} else {
		subject = fmt.Sprintf("[Sentinel][%s] %s: %d alert (%s)", top, host, len(alerts), countText(counts))
	}
	if len([]rune(subject)) > 180 {
		subject = string([]rune(subject)[:180]) + "…"
	}
	var b strings.Builder
	if len(alerts) > 1 {
		fmt.Fprintf(&b, "%s · %d alert (%s)\n", host, len(alerts), countText(counts))
	}
	for i, a := range alerts {
		if len(alerts) > 1 {
			fmt.Fprintf(&b, "\n[%d] ", i+1)
		}
		fmt.Fprintf(&b, "%s %s · %s · %s\n%s\n", marker[a.Severity], strings.ToUpper(a.Severity), host,
			a.OccurredAt.In(loc).Format("2006-01-02 15:04:05 MST"), a.Title)
		fmt.Fprintf(&b, "    aturan: %s\n", a.RuleID)
		writeAttrs(&b, a.Attributes, "    ")
		if a.Suppressed > 0 && !a.Rollup {
			fmt.Fprintf(&b, "    (+%d kejadian serupa digabung)\n", a.Suppressed)
		}
	}
	b.WriteString(footer)
	return subject, b.String()
}

func countText(counts map[string]int) string {
	var parts []string
	for _, s := range []string{"critical", "warn", "info"} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	return strings.Join(parts, ", ")
}

// FormatDigest memformat ringkasan harian: semua kejadian sejak ringkasan
// sebelumnya, dikelompokkan per severity (termasuk yang sudah dikirim).
func FormatDigest(d Digest, loc *time.Location) (subject, body string) {
	type line struct {
		DigestLine
		severity, title string
	}
	groups := map[string][]line{}
	totals := map[string]int{}
	var total int64
	for _, l := range d.Lines {
		var sample struct {
			Severity string `json:"severity"`
			Title    string `json:"title"`
		}
		_ = json.Unmarshal(l.Sample, &sample)
		sev := sample.Severity
		if rank[sev] == 0 && sev != "info" {
			sev = "info"
		}
		groups[sev] = append(groups[sev], line{l, sev, sample.Title})
		totals[sev] += int(l.Count)
		total += l.Count
	}
	subject = fmt.Sprintf("[Sentinel][RINGKASAN] %s %s: %d kejadian (%s)", d.Host, d.At.In(loc).Format("2006-01-02"), total, countText(totals))
	var b strings.Builder
	fmt.Fprintf(&b, "Ringkasan harian %s, semua kejadian sejak ringkasan sebelumnya.\n", d.Host)
	for _, sev := range []string{"critical", "warn", "info"} {
		if len(groups[sev]) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s %s (%d)\n", marker[sev], strings.ToUpper(sev), totals[sev])
		for _, l := range groups[sev] {
			fmt.Fprintf(&b, "- %-28s %6dx  %s s/d %s\n", l.RuleID, l.Count,
				l.First.In(loc).Format("01-02 15:04"), l.Last.In(loc).Format("01-02 15:04"))
			if l.title != "" {
				fmt.Fprintf(&b, "    terakhir: %s\n", l.title)
			}
		}
	}
	b.WriteString(footer)
	return subject, b.String()
}

func writeAttrs(b *strings.Builder, attrs map[string]any, indent string) {
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		var v string
		switch val := attrs[k].(type) {
		case string:
			v = val
		default:
			raw, err := json.Marshal(val)
			if err != nil {
				continue
			}
			v = string(raw)
		}
		if v == "" || v == "null" {
			continue
		}
		if len(v) > 400 {
			v = v[:400] + "…"
		}
		fmt.Fprintf(b, "%s%s: %s\n", indent, k, v)
	}
}
