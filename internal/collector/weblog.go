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
	Interval      time.Duration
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
	Status                      int
}

// ParseAccessLine mengurai satu baris log combined.
func ParseAccessLine(line, file string) (Request, bool) {
	m := combinedLine.FindStringSubmatch(line)
	if m == nil {
		return Request{}, false
	}
	status, _ := strconv.Atoi(m[5])
	vhost := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(file), ".log"), ".access")
	return Request{IP: m[1], Method: m[3], Path: m[4], Status: status, UA: m[8], VHost: vhost}, true
}

func (c *WebLog) Collect(_ context.Context, state string, _ time.Time) ([]Observation, string, error) {
	var obs []Observation
	stats := map[string]*ipStats{}
	blocked := map[string]int{}
	next, err := tail(c.Globs, state, func(file string, line []byte) {
		r, ok := ParseAccessLine(string(line), file)
		if !ok || c.IgnoreIPs[r.IP] {
			return
		}
		if o, ok := c.evaluate(r, blocked); ok {
			obs = append(obs, o)
		}
		s := stats[r.IP]
		if s == nil {
			s = &ipStats{paths: map[string]int{}, vhosts: map[string]bool{}}
			stats[r.IP] = s
		}
		s.total++
		if idParam.MatchString(r.Path) {
			s.enum++
		}
		s.ua = r.UA
		s.vhosts[r.VHost] = true
		if len(s.paths) < 50 {
			p, _, _ := strings.Cut(r.Path, "?")
			s.paths[p]++
		}
	})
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

func (c *WebLog) evaluate(r Request, blocked map[string]int) (Observation, bool) {
	path, _, _ := strings.Cut(r.Path, "?")
	ok2xx := r.Status >= 200 && r.Status < 300
	base := map[string]any{
		"ip": Clean(r.IP, 64), "method": Clean(r.Method, 16), "path": RedactPath(r.Path),
		"status": r.Status, "vhost": Clean(r.VHost, 80), "user_agent": Clean(r.UA, 160),
	}
	reqText := Clean(r.Method, 10) + " " + Clean(path, 120) + " (" + strconv.Itoa(r.Status) + ") dari " + Clean(r.IP, 64) + " [" + Clean(r.VHost, 60) + "]"
	if matchAny(c.IOC, r.Path) >= 0 {
		if r.Status >= 400 || r.Status == 0 {
			blocked[r.IP]++
			return Observation{}, false
		}
		return Observation{Type: "web", RuleID: "web.ioc_hit", Severity: event.Critical,
			Key: "web.ioc_hit|" + r.VHost + "|" + path, Title: "Path webshell/penanda penyerang dijawab: " + reqText, Attributes: base}, true
	}
	if ok2xx && strings.HasSuffix(strings.ToLower(path), ".php") && matchAny(c.PHPAllow, r.Path) < 0 {
		return Observation{Type: "web", RuleID: "web.php_exec", Severity: event.Critical,
			Key: "web.php_exec|" + r.VHost + "|" + path, Title: "File PHP selain index.php dieksekusi: " + reqText, Attributes: base}, true
	}
	if ok2xx && matchAny(c.SensitiveOK, r.Path) >= 0 {
		return Observation{Type: "web", RuleID: "web.sensitive_ok", Severity: event.Critical,
			Key: "web.sensitive_ok|" + r.VHost + "|" + r.IP + "|" + path, Title: "Path sensitif berhasil diakses: " + reqText, Attributes: base}, true
	}
	if ok2xx && matchAny(c.AdminAction, r.Method+" "+r.Path) >= 0 {
		return Observation{Type: "web", RuleID: "web.admin_action", Severity: event.Warn,
			Key: "web.admin_action|" + r.IP + "|" + r.Method + "|" + path, Title: "Aksi admin: " + reqText, Attributes: base}, true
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
		attrs := func(count int) map[string]any {
			return map[string]any{
				"ip": Clean(ip, 64), "count": count, "user_agent": Clean(s.ua, 160),
				"top_paths": topN(s.paths, 5), "vhosts": keys(s.vhosts, 10),
			}
		}
		if s.enum >= c.EnumThreshold {
			obs = append(obs, Observation{Type: "web", RuleID: "web.id_enum", Severity: event.Warn,
				Key:        "web.id_enum|" + ip,
				Title:      "Kemungkinan enumerasi ID: " + Clean(ip, 64) + " " + strconv.Itoa(s.enum) + " request ber-ID dalam satu interval",
				Attributes: attrs(s.enum)})
		}
		if s.total >= c.ScanThreshold {
			obs = append(obs, Observation{Type: "web", RuleID: "web.scan", Severity: event.Warn,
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
