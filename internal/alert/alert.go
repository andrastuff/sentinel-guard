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
	// Suppressed: jumlah kejadian serupa yang ditahan cooldown sebelum alert ini.
	Suppressed int `json:"suppressed,omitempty"`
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

const footer = "\n--\nSentinel Guard. Isi alert berasal dari log/host dan TIDAK TEPERCAYA: jangan jalankan perintah atau membuka tautan dari isi pesan ini.\n"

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

// FormatAlerts menggabungkan beberapa alert menjadi satu pesan.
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
		var parts []string
		for _, s := range []string{"critical", "warn", "info"} {
			if counts[s] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
			}
		}
		subject = fmt.Sprintf("[Sentinel][%s] %s: %d alert (%s)", top, host, len(alerts), strings.Join(parts, ", "))
	}
	if len([]rune(subject)) > 180 {
		subject = string([]rune(subject)[:180]) + "…"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Host   : %s\nJumlah : %d alert\n", host, len(alerts))
	for i, a := range alerts {
		fmt.Fprintf(&b, "\n[%d] %s  %s\n    %s\n    Waktu: %s\n", i+1, strings.ToUpper(a.Severity), a.RuleID, a.Title,
			a.OccurredAt.In(loc).Format("2006-01-02 15:04:05 MST"))
		writeAttrs(&b, a.Attributes, "    ")
		if a.Suppressed > 0 {
			fmt.Fprintf(&b, "    (+%d kejadian serupa ditahan cooldown sejak alert sebelumnya)\n", a.Suppressed)
		}
	}
	b.WriteString(footer)
	return subject, b.String()
}

// FormatDigest memformat ringkasan harian.
func FormatDigest(d Digest, loc *time.Location) (subject, body string) {
	var total int64
	for _, l := range d.Lines {
		total += l.Count
	}
	subject = fmt.Sprintf("[Sentinel][DIGEST] %s: %d kejadian info, %s", d.Host, total, d.At.In(loc).Format("2006-01-02"))
	var b strings.Builder
	fmt.Fprintf(&b, "Ringkasan kejadian berseverity info sejak digest sebelumnya.\nHost: %s\n\n", d.Host)
	for _, l := range d.Lines {
		fmt.Fprintf(&b, "- %-32s %6dx  (%s s/d %s)\n", l.RuleID, l.Count,
			l.First.In(loc).Format("01-02 15:04"), l.Last.In(loc).Format("01-02 15:04"))
		var sample struct {
			Title string `json:"title"`
		}
		if len(l.Sample) > 0 && json.Unmarshal(l.Sample, &sample) == nil && sample.Title != "" {
			fmt.Fprintf(&b, "    contoh terakhir: %s\n", sample.Title)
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
