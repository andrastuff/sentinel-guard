package collector

import (
	"context"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

// Format log "combined" nginx/apache.
var combinedLine = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?`)

var idParam = regexp.MustCompile(`(?i)[?&](id|uuid|invoice_id|user_id)=|/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// WebLog membaca access log dan menilai tiap request serta agregat per IP
// dalam satu putaran (ambang berlaku per interval).
type WebLog struct {
	Globs         []string
	IOC           []*regexp.Regexp
	PHPAllow      []*regexp.Regexp
	SensitiveOK   []*regexp.Regexp
	AdminAction   []*regexp.Regexp
	ScanThreshold int
	EnumThreshold int
	IgnoreIPs     map[string]bool
	// TrustedIPs: panggilan internal (loopback, IP host). Akses sensitif, aksi admin,
	// dan volume tinggi dari IP ini hanya masuk ringkasan. Webshell tetap critical.
	TrustedIPs map[string]bool
	// PHPExec mengaktifkan web.php_exec (profil php).
	PHPExec  bool
	Interval time.Duration
}

func (c *WebLog) Name() string           { return "weblog" }
func (c *WebLog) Every() time.Duration   { return c.Interval }
func (c *WebLog) FromStartState() string { return fromStartTailState }

type ipStats struct {
	total, enum int
	ua          string
	paths       map[string]int
	vhosts      map[string]bool
}

type Request struct {
	IP, Method, Path, UA, VHost string
	Status, Size                int
}

// ParseAccessLine mengurai satu baris log combined.
func ParseAccessLine(line, file string) (Request, bool) {
	m := combinedLine.FindStringSubmatch(line)
	if m == nil {
		return Request{}, false
	}
	status, _ := strconv.Atoi(m[5])
	size, _ := strconv.Atoi(m[6])
	vhost := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(file), ".log"), ".access")
	return Request{IP: m[1], Method: m[3], Path: m[4], Status: status, Size: size, UA: m[8], VHost: vhost}, true
}

// catchAllMin: jumlah path .php berbeda dengan ukuran respons 200 yang sama
// pada satu vhost sebelum dianggap SPA/catch-all (menjawab 200 untuk apa pun).
// Dibuat tinggi: penyerang yang menanam beberapa webshell kecil berisi sama
// juga menghasilkan ukuran respons yang sama, dan itu harus tetap terlihat.
const catchAllMin = 10

type phpHit struct {
	obs  Observation
	path string
}

func (c *WebLog) Collect(_ context.Context, state string, _ time.Time) ([]Observation, string, error) {
	var obs []Observation
	stats := map[string]*ipStats{}
	blocked := map[string]int{}
	php := map[string][]phpHit{} // vhost|size -> eksekusi .php
	next, err := tail(c.Globs, state, func(file string, line []byte) {
		r, ok := ParseAccessLine(string(line), file)
		if !ok || c.IgnoreIPs[r.IP] {
			return
		}
		if o, ok := c.evaluate(r, blocked); ok {
			if o.RuleID == "web.php_exec" {
				k := r.VHost + "|" + strconv.Itoa(r.Size)
				p, _, _ := strings.Cut(r.Path, "?")
				php[k] = append(php[k], phpHit{o, p})
			} else {
				obs = append(obs, o)
			}
		}
		s := stats[r.IP]
		if s == nil {
			s = &ipStats{paths: map[string]int{}, vhosts: map[string]bool{}}
			stats[r.IP] = s
		}
		s.total++
		if idParam.MatchString(r.Path) && !isNextRSCPrefetch(r.Method, r.Path) {
			s.enum++
		}
		s.ua = r.UA
		s.vhosts[r.VHost] = true
		if len(s.paths) < 50 {
			p, _, _ := strings.Cut(r.Path, "?")
			s.paths[p]++
		}
	})
	obs = append(obs, catchAll(php)...)
	obs = append(obs, c.aggregate(stats)...)
	if total := sumValues(blocked); total > 0 {
		obs = append(obs, Observation{
			Type: "web", RuleID: "web.ioc_blocked", Severity: event.Info, Key: "web.ioc_blocked",
			Title:      strconv.Itoa(total) + " request ke path webshell/penanda penyerang ditolak (4xx/444)",
			Attributes: map[string]any{"count": total, "top_ips": topN(blocked, 5)},
		})
	}
	return obs, next, err
}

// catchAll memisahkan eksekusi .php asli dari vhost yang menjawab 200 dengan
// isi sama untuk path apa pun (SPA, halaman fallback). Yang kedua digabung
// menjadi satu warn agar tetap diperiksa, bukan dibuang.
func catchAll(php map[string][]phpHit) []Observation {
	keys := make([]string, 0, len(php))
	for k := range php {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []Observation
	for _, k := range keys {
		hits := php[k]
		distinct := map[string]bool{}
		for _, h := range hits {
			distinct[h.path] = true
		}
		if len(distinct) < catchAllMin {
			for _, h := range hits {
				out = append(out, h.obs)
			}
			continue
		}
		vhost, size, _ := strings.Cut(k, "|")
		paths := map[string]int{}
		for _, h := range hits {
			paths[h.path]++
		}
		out = append(out, Observation{
			Type: "web", RuleID: "web.catch_all", Severity: event.Warn, Key: "web.catch_all|" + vhost,
			Title: "Vhost " + Clean(vhost, 60) + " menjawab 200 (" + size + " byte) untuk " + strconv.Itoa(len(distinct)) +
				" path .php berbeda: kemungkinan SPA/fallback. Pastikan file-file itu memang tidak ada di server",
			Attributes: map[string]any{"vhost": Clean(vhost, 80), "size": size, "count": len(hits), "top_paths": topN(paths, 5)},
		})
	}
	return out
}

func (c *WebLog) evaluate(r Request, blocked map[string]int) (Observation, bool) {
	path, _, _ := strings.Cut(r.Path, "?")
	ok2xx := r.Status >= 200 && r.Status < 300
	trusted := c.TrustedIPs[r.IP]
	base := map[string]any{
		"ip": Clean(r.IP, 64), "method": Clean(r.Method, 16), "path": RedactPath(r.Path),
		"status": r.Status, "vhost": Clean(r.VHost, 80), "user_agent": Clean(r.UA, 160),
	}
	if trusted {
		base["ip_internal"] = true
	}
	demote := func(sev event.Severity) event.Severity {
		if trusted {
			return event.Info
		}
		return sev
	}
	reqText := Clean(r.Method, 10) + " " + Clean(path, 120) + " (" + strconv.Itoa(r.Status) + ") dari " + Clean(r.IP, 64) + " [" + Clean(r.VHost, 60) + "]"
	if matchAny(c.IOC, r.Path) >= 0 {
		// Hanya 2xx berarti file dijawab. 3xx (mis. redirect http -> https di
		// server default) dan 4xx/444 berarti tidak dijalankan: dihitung sebagai percobaan.
		if r.Status < 200 || r.Status >= 300 {
			blocked[r.IP]++
			return Observation{}, false
		}
		// Tetap critical walau dari IP internal: penyerang bisa memakai tunnel dari host sendiri.
		return Observation{Type: "web", RuleID: "web.ioc_hit", Severity: event.Critical,
			Key: "web.ioc_hit|" + r.VHost + "|" + path, Title: "Path webshell/penanda penyerang dijawab: " + reqText, Attributes: base}, true
	}
	if c.PHPExec && ok2xx && strings.HasSuffix(strings.ToLower(path), ".php") && matchAny(c.PHPAllow, r.Path) < 0 {
		return Observation{Type: "web", RuleID: "web.php_exec", Severity: event.Critical,
			Key: "web.php_exec|" + r.VHost + "|" + path, Title: "File PHP selain index.php dieksekusi: " + reqText, Attributes: base}, true
	}
	if ok2xx && matchAny(c.SensitiveOK, r.Path) >= 0 {
		return Observation{Type: "web", RuleID: "web.sensitive_ok", Severity: demote(event.Critical),
			Key: "web.sensitive_ok|" + r.VHost + "|" + path, Title: "Path sensitif berhasil diakses: " + reqText, Attributes: base}, true
	}
	if ok2xx && matchAny(c.AdminAction, r.Method+" "+r.Path) >= 0 {
		return Observation{Type: "web", RuleID: "web.admin_action", Severity: demote(event.Warn),
			Key: "web.admin_action|" + r.Method + "|" + path, Title: "Aksi admin: " + reqText, Attributes: base}, true
	}
	return Observation{}, false
}

func (c *WebLog) aggregate(stats map[string]*ipStats) []Observation {
	var obs []Observation
	ips := make([]string, 0, len(stats))
	for ip := range stats {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	for _, ip := range ips {
		s := stats[ip]
		sev := event.Warn
		if c.TrustedIPs[ip] {
			sev = event.Info
		}
		attrs := func(count int) map[string]any {
			return map[string]any{
				"ip": Clean(ip, 64), "count": count, "user_agent": Clean(s.ua, 160),
				"top_paths": topN(s.paths, 5), "vhosts": keys(s.vhosts, 10),
			}
		}
		if s.enum >= c.EnumThreshold {
			obs = append(obs, Observation{Type: "web", RuleID: "web.id_enum", Severity: sev,
				Key:        "web.id_enum|" + ip,
				Title:      "Kemungkinan enumerasi ID: " + Clean(ip, 64) + " " + strconv.Itoa(s.enum) + " request ber-ID dalam satu interval",
				Attributes: attrs(s.enum)})
		}
		if s.total >= c.ScanThreshold {
			obs = append(obs, Observation{Type: "web", RuleID: "web.scan", Severity: sev,
				Key:        "web.scan|" + ip,
				Title:      "Volume request tinggi/pemindaian: " + Clean(ip, 64) + " " + strconv.Itoa(s.total) + " request dalam satu interval",
				Attributes: attrs(s.total)})
		}
	}
	return obs
}

func sumValues(m map[string]int) int {
	t := 0
	for _, v := range m {
		t += v
	}
	return t
}

// isNextRSCPrefetch mengenali prefetch Next.js App Router (<Link> ?_rsc=...) pada
// halaman non-API agar daftar item ber-UUID tidak memicu false positive web.id_enum.
// Request non-GET, endpoint /api/, atau query berparameter id/uuid tetap dihitung.
func isNextRSCPrefetch(method, rawPath string) bool {
	if !strings.EqualFold(method, "GET") {
		return false
	}
	p, q, ok := strings.Cut(rawPath, "?")
	if !ok || q == "" || strings.HasPrefix(strings.ToLower(p), "/api/") {
		return false
	}
	hasRSC := false
	for _, part := range strings.Split(q, "&") {
		k, v, _ := strings.Cut(part, "=")
		switch strings.ToLower(k) {
		case "_rsc":
			if v != "" {
				hasRSC = true
			}
		case "id", "uuid", "invoice_id", "user_id":
			return false
		}
	}
	return hasRSC
}

func topN(m map[string]int, n int) []map[string]any {
	type kv struct {
		k string
		v int
	}
	list := make([]kv, 0, len(m))
	for k, v := range m {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].v != list[j].v {
			return list[i].v > list[j].v
		}
		return list[i].k < list[j].k
	})
	out := []map[string]any{}
	for i := 0; i < len(list) && i < n; i++ {
		out = append(out, map[string]any{"value": RedactPath(list[i].k), "count": list[i].v})
	}
	return out
}

func keys(m map[string]bool, n int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, Clean(k, 80))
	}
	sort.Strings(out)
	if len(out) > n {
		out = out[:n]
	}
	return out
}
