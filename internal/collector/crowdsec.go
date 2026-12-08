package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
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
	LAPI            string       // mis. http://127.0.0.1:8080
	APIKey          string       // rahasia: jangan pernah masuk ke error, judul, atribut, atau log
	AlertsCredsPath string       // opsional: path local_api_credentials.yaml untuk mengambil detail alert lokal
	IgnoreOrigins   []string     // tanpa beda huruf besar/kecil; nil = CAPI,lists
	Client          *http.Client // nil = client dengan timeout 10 detik
	Interval        time.Duration

	watcherToken string
}

const (
	// DefaultCrowdSecAlertsCreds adalah kredensial watcher lokal bawaan CrowdSec
	// untuk membaca metadata alert (target_uri, method, status, events_count).
	DefaultCrowdSecAlertsCreds = "/etc/crowdsec/local_api_credentials.yaml"

	crowdsecMaxObs          = 200
	crowdsecMaxAlertLookups = 20
	crowdsecStartupLimit    = 64 << 20 // startup=true memuat seluruh blocklist komunitas
	crowdsecDeltaLimit      = 16 << 20
	crowdsecAlertsLimit     = 8 << 20
	crowdsecUserAgent       = "sentinel-guard/0.2"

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
		return c.observe(ctx, list), prev, nil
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
		return c.observe(ctx, s.New), prev, nil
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
	req.Header.Set("User-Agent", crowdsecUserAgent)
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

// scrub memastikan API key, password watcher, dan token tidak pernah ikut di pesan error.
func (c *CrowdSec) scrub(err error, extraSecrets ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	changed := false
	for _, sec := range append([]string{c.APIKey, c.watcherToken}, extraSecrets...) {
		if sec != "" && strings.Contains(msg, sec) {
			msg = strings.ReplaceAll(msg, sec, "***")
			changed = true
		}
	}
	if !changed {
		return err
	}
	return errors.New(msg)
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

type keptCrowdSecDecision struct {
	d      crowdsecDecision
	origin string
	sev    event.Severity
}

func (c *CrowdSec) observe(ctx context.Context, decisions []crowdsecDecision) []Observation {
	var kept []keptCrowdSecDecision
	for _, d := range decisions {
		origin := Clean(strings.TrimSpace(d.Origin), 32)
		if c.ignored(origin) {
			continue
		}
		_, sev, _ := crowdsecRule(d.Scenario, origin)
		kept = append(kept, keptCrowdSecDecision{d: d, origin: origin, sev: sev})
	}
	var overflowObs *Observation
	if len(kept) > crowdsecMaxObs {
		// Prioritaskan severity tertinggi agar eksploit tidak terpotong.
		rank := map[event.Severity]int{event.Critical: 0, event.Warn: 1, event.Info: 2}
		sort.SliceStable(kept, func(i, j int) bool { return rank[kept[i].sev] < rank[kept[j].sev] })
		rest := kept[crowdsecMaxObs:]
		kept = kept[:crowdsecMaxObs]
		counts := map[string]int{}
		for _, k := range rest {
			counts[Clean(k.d.Scenario, 160)]++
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
		o := Observation{Type: "crowdsec", RuleID: "crowdsec.overflow", Severity: event.Warn, Key: "crowdsec.overflow",
			Title:      Clean(fmt.Sprintf("CrowdSec: %d keputusan lain tidak ditampilkan (batas %d per putaran)", len(rest), crowdsecMaxObs), maxTitle),
			Attributes: map[string]any{"remaining": len(rest), "top_scenarios": Clean(strings.Join(top, ", "), maxAttr)}}
		overflowObs = &o
	}

	alertsByIP := c.fetchAlertsForDecisions(ctx, kept)
	obs := make([]Observation, 0, len(kept)+1)
	for _, k := range kept {
		a := matchCrowdSecAlert(k.d, alertsByIP[strings.TrimSpace(k.d.Value)])
		obs = append(obs, crowdsecObservation(k.d, k.origin, a))
	}
	if overflowObs != nil {
		obs = append(obs, *overflowObs)
	}
	return obs
}

type crowdsecAlertKV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type crowdsecAlertEvent struct {
	Meta []crowdsecAlertKV `json:"meta"`
}

type crowdsecAlert struct {
	ID          int64                `json:"id"`
	Scenario    string               `json:"scenario"`
	Message     string               `json:"message"`
	EventsCount int                  `json:"events_count"`
	Decisions   []crowdsecDecision   `json:"decisions"`
	Meta        []crowdsecAlertKV    `json:"meta"`
	Events      []crowdsecAlertEvent `json:"events"`
	Source      struct {
		CN     string `json:"cn"`
		ASName string `json:"as_name"`
	} `json:"source"`
}

func crowdsecRule(scenario, origin string) (string, event.Severity, string) {
	switch {
	case strings.EqualFold(origin, "cscli") || strings.EqualFold(origin, "console"):
		return "crowdsec.decision_manual", event.Info, "CrowdSec (manual " + origin + ")"
	case crowdsecExploit.MatchString(scenario):
		return "crowdsec.decision_exploit", event.Critical, "CrowdSec EKSPLOIT"
	default:
		return "crowdsec.decision", event.Info, "CrowdSec"
	}
}

func crowdsecObservation(d crowdsecDecision, origin string, al *crowdsecAlert) Observation {
	scenario := Clean(d.Scenario, 160)
	value := Clean(d.Value, 64)
	scope := Clean(d.Scope, 32)
	typ := Clean(d.Type, 32)
	dur := crowdsecDuration(d.Duration)

	rule, sev, prefix := crowdsecRule(scenario, origin)
	baseReason := crowdsecReason(scenario, origin)
	attrs := map[string]any{
		"ip":          value,
		"scope":       scope,
		"type":        typ,
		"duration":    dur,
		"scenario":    scenario,
		"origin":      origin,
		"decision_id": d.ID,
		"reason":      baseReason,
	}

	title := fmt.Sprintf("%s: %s %s %s selama %s (%s)", prefix, typ, scope, value, dur, scenario)
	if al != nil {
		detail, titleDetail := enrichCrowdSecAttrs(attrs, al)
		if detail != "" {
			attrs["reason"] = Clean(baseReason+" ("+detail+")", maxAttr)
		}
		if titleDetail != "" {
			title = fmt.Sprintf("%s: %s %s %s selama %s — %s (%s)", prefix, typ, scope, value, dur, baseReason, titleDetail)
		}
	}
	return Observation{
		Type:       "crowdsec",
		RuleID:     rule,
		Severity:   sev,
		Key:        rule + "|" + scenario,
		Title:      Clean(title, maxTitle),
		Attributes: attrs,
	}
}

var crowdsecScenarioReasons = map[string]string{
	"http-admin-interface-probing":   "Pemindaian berulang ke halaman admin/login",
	"http-probing":                   "Pemindaian massal path HTTP (banyak 404/error)",
	"http-sensitive-files":           "Percobaan akses file sensitif (.env, .git, backup, config)",
	"http-backdoors-attempts":        "Percobaan akses path webshell atau backdoor",
	"http-bad-user-agent":            "Request memakai User-Agent scanner/bot eksploitasi",
	"http-path-traversal-probing":    "Percobaan path traversal (../)",
	"http-sqli-probing":              "Percobaan SQL injection pada request HTTP",
	"http-xss-probing":               "Percobaan Cross-Site Scripting (XSS)",
	"http-crawl-non_statics":         "Crawling agresif ke banyak endpoint non-statis",
	"http-open-proxy":                "Percobaan penyalahgunaan server sebagai open proxy",
	"http-generic-bf":                "Brute-force HTTP berulang",
	"http-dos-invalid-http-requests": "Banjir request HTTP tidak valid",
	"ssh-bf":                         "Brute-force login SSH berulang",
	"ssh-slow-bf":                    "Brute-force login SSH bertempo lambat",
}

func crowdsecReason(scenario, origin string) string {
	if strings.EqualFold(origin, "cscli") || strings.EqualFold(origin, "console") {
		return Clean("Diblokir manual melalui "+origin, maxAttr)
	}
	s := strings.TrimSpace(scenario)
	name := s
	if _, after, ok := strings.Cut(s, "/"); ok {
		name = after
	}
	lower := strings.ToLower(name)
	if r, ok := crowdsecScenarioReasons[lower]; ok {
		return r
	}
	switch {
	case strings.Contains(lower, "cve-"):
		return Clean("Percobaan eksploitasi celah CVE ("+name+")", maxAttr)
	case strings.Contains(lower, "probing") || strings.Contains(lower, "scan"):
		return Clean("Pemindaian atau probing berulang ("+name+")", maxAttr)
	case strings.Contains(lower, "bf") || strings.Contains(lower, "bruteforce"):
		return Clean("Percobaan brute-force berulang ("+name+")", maxAttr)
	case s != "":
		return Clean("Dipicu skenario CrowdSec: "+s, maxAttr)
	default:
		return "Dipicu deteksi lokal CrowdSec"
	}
}

func enrichCrowdSecAttrs(attrs map[string]any, al *crowdsecAlert) (detail, titleDetail string) {
	if al.EventsCount > 0 {
		attrs["events_count"] = al.EventsCount
	}
	if cn := Clean(strings.TrimSpace(al.Source.CN), 8); cn != "" {
		attrs["country"] = cn
	}

	meta := map[string]string{}
	for _, m := range al.Meta {
		meta[strings.ToLower(strings.TrimSpace(m.Key))] = m.Value
	}
	methods := parseCrowdSecMetaList(meta["method"], false, 3)
	statuses := parseCrowdSecMetaList(meta["status"], false, 4)
	uris := parseCrowdSecMetaList(meta["target_uri"], true, 5)
	if len(methods) > 0 {
		attrs["http_method"] = Clean(strings.Join(methods, ", "), maxAttr)
	}
	if len(statuses) > 0 {
		attrs["http_status"] = Clean(strings.Join(statuses, ", "), maxAttr)
	}
	if len(uris) > 0 {
		attrs["target_uri"] = Clean(strings.Join(uris, ", "), maxAttr)
	}
	if logSrc := firstCrowdSecEventMeta(al.Events, "datasource_path", "service"); logSrc != "" {
		attrs["log_source"] = Clean(logSrc, maxAttr)
	}

	var parts []string
	if al.EventsCount > 0 {
		parts = append(parts, fmt.Sprintf("%d event", al.EventsCount))
	}
	reqParts := []string{}
	if len(methods) > 0 {
		reqParts = append(reqParts, strings.Join(methods, "/"))
	}
	if len(uris) > 0 {
		reqParts = append(reqParts, strings.Join(uris, ", "))
	}
	if len(reqParts) > 0 {
		s := strings.Join(reqParts, " ")
		if len(statuses) > 0 {
			s += " -> " + strings.Join(statuses, "/")
		}
		parts = append(parts, s)
	} else if len(statuses) > 0 {
		parts = append(parts, "status "+strings.Join(statuses, "/"))
	} else if logSrc, ok := attrs["log_source"].(string); ok && logSrc != "" {
		parts = append(parts, "sumber "+logSrc)
	}
	detail = strings.Join(parts, "; ")

	if len(uris) > 0 {
		shortURI := uris[0]
		if len(uris) > 1 {
			shortURI += fmt.Sprintf(" (+%d path)", len(uris)-1)
		}
		if al.EventsCount > 0 {
			titleDetail = fmt.Sprintf("%dx: %s", al.EventsCount, shortURI)
		} else {
			titleDetail = shortURI
		}
	} else if al.EventsCount > 0 {
		titleDetail = fmt.Sprintf("%d event", al.EventsCount)
	}
	return detail, titleDetail
}

func parseCrowdSecMetaList(raw string, redact bool, maxItems int) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var vals []string
	if strings.HasPrefix(raw, "[") {
		var arr []string
		if json.Unmarshal([]byte(raw), &arr) == nil {
			vals = arr
		}
	}
	if len(vals) == 0 {
		for _, p := range strings.Split(raw, ",") {
			if p = strings.TrimSpace(p); p != "" {
				vals = append(vals, p)
			}
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if redact {
			v = RedactPath(v)
		} else {
			v = Clean(v, 64)
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if maxItems > 0 && len(out) >= maxItems {
			break
		}
	}
	return out
}

func firstCrowdSecEventMeta(events []crowdsecAlertEvent, keys ...string) string {
	for _, k := range keys {
		for _, ev := range events {
			for _, m := range ev.Meta {
				if strings.EqualFold(strings.TrimSpace(m.Key), k) && strings.TrimSpace(m.Value) != "" {
					return strings.TrimSpace(m.Value)
				}
			}
		}
	}
	return ""
}

func matchCrowdSecAlert(d crowdsecDecision, alerts []crowdsecAlert) *crowdsecAlert {
	for i := range alerts {
		for _, dec := range alerts[i].Decisions {
			if dec.ID != 0 && dec.ID == d.ID {
				return &alerts[i]
			}
		}
	}
	for i := range alerts {
		if d.Scenario != "" && strings.EqualFold(strings.TrimSpace(alerts[i].Scenario), strings.TrimSpace(d.Scenario)) {
			return &alerts[i]
		}
	}
	return nil
}

func (c *CrowdSec) fetchAlertsForDecisions(ctx context.Context, kept []keptCrowdSecDecision) map[string][]crowdsecAlert {
	if c.AlertsCredsPath == "" || !isLoopbackURL(c.LAPI) || len(kept) == 0 {
		return nil
	}
	login, pass, ok := readCrowdSecWatcherCreds(c.AlertsCredsPath)
	if !ok {
		return nil
	}
	out := map[string][]crowdsecAlert{}
	seenIP := map[string]bool{}
	lookups := 0
	for _, k := range kept {
		if strings.EqualFold(k.origin, "cscli") || strings.EqualFold(k.origin, "console") {
			continue
		}
		ip := strings.TrimSpace(k.d.Value)
		if ip == "" || seenIP[ip] {
			continue
		}
		seenIP[ip] = true
		alerts, loginFailed, err := c.fetchAlertsByIP(ctx, ip, login, pass)
		if err != nil {
			if ctx.Err() != nil || loginFailed {
				return out
			}
			// Best-effort per IP: satu IP yang gagal (mis. payload sangat besar)
			// tidak boleh membatalkan enrichment IP berikutnya.
			continue
		}
		if len(alerts) > 0 {
			out[ip] = alerts
		}
		lookups++
		if lookups >= crowdsecMaxAlertLookups {
			break
		}
	}
	return out
}

func (c *CrowdSec) fetchAlertsByIP(ctx context.Context, ip, login, pass string) ([]crowdsecAlert, bool, error) {
	if c.watcherToken == "" {
		tok, err := c.watcherLogin(ctx, login, pass)
		if err != nil {
			return nil, true, err
		}
		c.watcherToken = tok
	}
	path := "/v1/alerts?" + url.Values{"ip": {ip}, "limit": {"5"}}.Encode()
	var alerts []crowdsecAlert
	status, err := c.getWithBearer(ctx, path, c.watcherToken, crowdsecAlertsLimit, &alerts, pass)
	if status == http.StatusUnauthorized {
		tok, lerr := c.watcherLogin(ctx, login, pass)
		if lerr != nil {
			c.watcherToken = ""
			return nil, true, lerr
		}
		c.watcherToken = tok
		alerts = nil
		_, err = c.getWithBearer(ctx, path, c.watcherToken, crowdsecAlertsLimit, &alerts, pass)
	}
	return alerts, false, err
}

func (c *CrowdSec) watcherLogin(ctx context.Context, login, pass string) (string, error) {
	client := c.httpClient()
	body, err := json.Marshal(map[string]string{"machine_id": login, "password": pass})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.LAPI, "/")+"/v1/watchers/login", bytes.NewReader(body))
	if err != nil {
		return "", c.scrub(err, pass)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", crowdsecUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("crowdsec: watcher login transport error")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("crowdsec: watcher login status %d", resp.StatusCode)
	}
	var res struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&res); err != nil || strings.TrimSpace(res.Token) == "" {
		return "", errors.New("crowdsec: invalid watcher login response")
	}
	return res.Token, nil
}

func (c *CrowdSec) getWithBearer(ctx context.Context, path, token string, limit int64, out any, secrets ...string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.LAPI, "/")+path, nil)
	if err != nil {
		return 0, c.scrub(err, secrets...)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", crowdsecUserAgent)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, errors.New("crowdsec: alerts request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, fmt.Errorf("crowdsec: alerts status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(out); err != nil {
		return resp.StatusCode, fmt.Errorf("crowdsec: decode alerts: %w", c.scrub(err, secrets...))
	}
	return resp.StatusCode, nil
}

func (c *CrowdSec) httpClient() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func readCrowdSecWatcherCreds(path string) (login, password string, ok bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, hasColon := strings.Cut(line, ":")
		if !hasColon {
			continue
		}
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		switch strings.TrimSpace(k) {
		case "login", "machine_id":
			login = v
		case "password":
			password = v
		}
	}
	return login, password, login != "" && password != ""
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.TrimSpace(u.Hostname())
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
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
