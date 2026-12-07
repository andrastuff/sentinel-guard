package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

// CrowdSec membaca keputusan (decision) dari Local API CrowdSec sebagai
// bouncer read-only dan melaporkan keputusan lokal yang BARU agar manusia
// diberi tahu. Collector ini tidak pernah memblokir apa pun sendiri.
//
// API key dibuat dengan `cscli bouncers add sentinel-guard`. LAPI mencatat
// posisi pull per bouncer, jadi panggilan stream startup=false hanya
// mengembalikan delta sejak pull sebelumnya.
type CrowdSec struct {
	LAPI          string       // mis. http://127.0.0.1:8080
	APIKey        string       // rahasia: jangan pernah masuk ke error, judul, atribut, atau log
	IgnoreOrigins []string     // tanpa beda huruf besar/kecil; nil = CAPI,lists
	Client        *http.Client // nil = client dengan timeout 10 detik
	Interval      time.Duration
}

const (
	crowdsecMaxObs       = 200
	crowdsecStartupLimit = 64 << 20 // startup=true memuat seluruh blocklist komunitas
	crowdsecDeltaLimit   = 16 << 20

	// State stream yang sudah memiliki baseline.
	crowdsecStreamState = `{"init":true}`
	// State mode scan-once -from-start: daftar keputusan aktif, tanpa stream.
	crowdsecListState = `{"mode":"list"}`
)

var defaultCrowdSecIgnore = []string{"CAPI", "lists"}

var crowdsecExploit = regexp.MustCompile(`(?i)cve|exploit|rce|log4j|backdoor|webshell|sqli`)

type crowdsecDecision struct {
	ID       int64  `json:"id"`
	Origin   string `json:"origin"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Duration string `json:"duration"`
	Scenario string `json:"scenario"`
}

type crowdsecStream struct {
	New     []crowdsecDecision `json:"new"`
	Deleted []crowdsecDecision `json:"deleted"`
}

type crowdsecState struct {
	Init bool   `json:"init,omitempty"`
	Mode string `json:"mode,omitempty"`
}

func (c *CrowdSec) Name() string           { return "crowdsec" }
func (c *CrowdSec) Every() time.Duration   { return c.Interval }
func (c *CrowdSec) FromStartState() string { return crowdsecListState }

func (c *CrowdSec) Collect(ctx context.Context, prev string, _ time.Time) ([]Observation, string, error) {
	var st crowdsecState
	if prev != "" {
		// State rusak diperlakukan seperti putaran pertama (baseline) agar
		// tidak membanjiri notifikasi.
		_ = json.Unmarshal([]byte(prev), &st)
	}
	switch {
	case st.Mode == "list":
		var list []crowdsecDecision
		if err := c.get(ctx, "/v1/decisions", crowdsecStartupLimit, &list); err != nil {
			return nil, prev, err
		}
		return c.observe(list), prev, nil
	case !st.Init:
		// Baseline: ambil semua keputusan aktif agar LAPI mencatat posisi
		// bouncer ini, tetapi jangan laporkan apa pun.
		var s crowdsecStream
		if err := c.get(ctx, "/v1/decisions/stream?startup=true", crowdsecStartupLimit, &s); err != nil {
			return nil, prev, err
		}
		return nil, crowdsecStreamState, nil
	default:
		var s crowdsecStream
		if err := c.get(ctx, "/v1/decisions/stream?startup=false", crowdsecDeltaLimit, &s); err != nil {
			return nil, prev, err
		}
		return c.observe(s.New), prev, nil
	}
}

func (c *CrowdSec) get(ctx context.Context, path string, limit int64, out any) error {
	endpoint, _, _ := strings.Cut(path, "?")
	if c.APIKey == "" {
		return errors.New("crowdsec: API key is empty (create one with `cscli bouncers add sentinel-guard`)")
	}
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.LAPI, "/")+path, nil)
	if err != nil {
		return fmt.Errorf("crowdsec: invalid LAPI address: %w", c.scrub(err))
	}
	req.Header.Set("X-Api-Key", c.APIKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "sentinel-guard")
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("crowdsec: GET %s: %w", endpoint, c.scrub(err))
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("crowdsec: GET %s: API key rejected (status %d); create one with `cscli bouncers add sentinel-guard`", endpoint, resp.StatusCode)
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return fmt.Errorf("crowdsec: GET %s: unexpected status %d", endpoint, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(out); err != nil {
		return fmt.Errorf("crowdsec: GET %s: decode response (limit %d MiB): %w", endpoint, limit>>20, c.scrub(err))
	}
	return nil
}

// scrub memastikan API key tidak pernah ikut di pesan error.
func (c *CrowdSec) scrub(err error) error {
	if err == nil || c.APIKey == "" || !strings.Contains(err.Error(), c.APIKey) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), c.APIKey, "***"))
}

func (c *CrowdSec) ignored(origin string) bool {
	list := c.IgnoreOrigins
	if list == nil {
		list = defaultCrowdSecIgnore
	}
	for _, o := range list {
		if strings.EqualFold(strings.TrimSpace(o), origin) {
			return true
		}
	}
	return false
}

func (c *CrowdSec) observe(decisions []crowdsecDecision) []Observation {
	var obs []Observation
	for _, d := range decisions {
		origin := Clean(strings.TrimSpace(d.Origin), 32)
		if c.ignored(origin) {
			continue
		}
		obs = append(obs, crowdsecObservation(d, origin))
	}
	if len(obs) <= crowdsecMaxObs {
		return obs
	}
	// Prioritaskan severity tertinggi agar eksploit tidak terpotong.
	rank := map[event.Severity]int{event.Critical: 0, event.Warn: 1, event.Info: 2}
	sort.SliceStable(obs, func(i, j int) bool { return rank[obs[i].Severity] < rank[obs[j].Severity] })
	rest := obs[crowdsecMaxObs:]
	counts := map[string]int{}
	for _, o := range rest {
		counts[o.Attributes["scenario"].(string)]++
	}
	scenarios := make([]string, 0, len(counts))
	for s := range counts {
		scenarios = append(scenarios, s)
	}
	sort.Slice(scenarios, func(i, j int) bool {
		if counts[scenarios[i]] != counts[scenarios[j]] {
			return counts[scenarios[i]] > counts[scenarios[j]]
		}
		return scenarios[i] < scenarios[j]
	})
	if len(scenarios) > 5 {
		scenarios = scenarios[:5]
	}
	top := make([]string, len(scenarios))
	for i, s := range scenarios {
		top[i] = s + " (" + strconv.Itoa(counts[s]) + ")"
	}
	overflow := Observation{Type: "crowdsec", RuleID: "crowdsec.overflow", Severity: event.Warn, Key: "crowdsec.overflow",
		Title:      Clean(fmt.Sprintf("CrowdSec: %d keputusan lain tidak ditampilkan (batas %d per putaran)", len(rest), crowdsecMaxObs), maxTitle),
		Attributes: map[string]any{"remaining": len(rest), "top_scenarios": Clean(strings.Join(top, ", "), maxAttr)}}
	return append(obs[:crowdsecMaxObs:crowdsecMaxObs], overflow)
}

func crowdsecObservation(d crowdsecDecision, origin string) Observation {
	scenario := Clean(d.Scenario, 160)
	value := Clean(d.Value, 64)
	scope := Clean(d.Scope, 32)
	typ := Clean(d.Type, 32)
	dur := crowdsecDuration(d.Duration)

	rule, sev, prefix := "crowdsec.decision", event.Warn, "CrowdSec"
	switch {
	case strings.EqualFold(origin, "cscli") || strings.EqualFold(origin, "console"):
		rule, sev, prefix = "crowdsec.decision_manual", event.Info, "CrowdSec (manual "+origin+")"
	case crowdsecExploit.MatchString(scenario):
		rule, sev, prefix = "crowdsec.decision_exploit", event.Critical, "CrowdSec EKSPLOIT"
	}
	title := fmt.Sprintf("%s: %s %s %s selama %s (%s)", prefix, typ, scope, value, dur, scenario)
	return Observation{Type: "crowdsec", RuleID: rule, Severity: sev, Key: rule + "|" + scenario, Title: Clean(title, maxTitle),
		Attributes: map[string]any{"ip": value, "scope": scope, "type": typ, "duration": dur, "scenario": scenario,
			"origin": origin, "decision_id": d.ID}}
}

// crowdsecDuration meringkas durasi Go (mis. "3h59m12.5s") menjadi bentuk
// pendek: "45s", "12m", "3h59m", "6d23h". Nilai yang tidak bisa diurai
// dikembalikan apa adanya setelah dibersihkan.
func crowdsecDuration(raw string) string {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return Clean(raw, 32)
	}
	neg := ""
	if d < 0 {
		neg, d = "-", -d
	}
	var s string
	switch {
	case d.Round(time.Second) < time.Minute:
		s = strconv.Itoa(int(math.Round(d.Seconds()))) + "s"
	case d.Round(time.Minute) < time.Hour:
		s = strconv.Itoa(int(d.Round(time.Minute)/time.Minute)) + "m"
	case d.Round(time.Minute) < 24*time.Hour:
		m := int(d.Round(time.Minute) / time.Minute)
		s = strconv.Itoa(m/60) + "h"
		if m%60 != 0 {
			s += strconv.Itoa(m%60) + "m"
		}
	default:
		h := int(d.Round(time.Hour) / time.Hour)
		s = strconv.Itoa(h/24) + "d"
		if h%24 != 0 {
			s += strconv.Itoa(h%24) + "h"
		}
	}
	return neg + s
}
