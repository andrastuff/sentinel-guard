package collector

import (
	"bufio"
	"context"
	"encoding/hex"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

// readOnlyAuditctl: auditctl yang hanya menampilkan status/aturan (-s, -l, -v).
var readOnlyAuditctl = regexp.MustCompile(`^\S*auditctl( +-[slv])+ *$`)

const (
	maxAuditPending = 5000 // serial yang belum selesai (menunggu EOE)
	maxAuditObs     = 200  // observasi per Collect, termasuk ringkasan overflow
	maxAuditGroups  = 2000 // grup agregasi di memori per Collect
	maxAuditSamples = 5
	maxAuditPaths   = 8  // record PATH yang disimpan per kejadian
	maxAuditRecords = 64 // record per kejadian
	maxAuditArgs    = 128
	maxAuditField   = 256
	auidUnset       = "4294967295"
)

// auditHeader mencocokkan awal record audit.log; prefix node= muncul bila
// name_format diaktifkan.
var auditHeader = regexp.MustCompile(`^(?:node=\S+ )?type=(\S+) msg=audit\(([0-9]+\.[0-9]+:[0-9]+)\):`)

// Audit membaca audit.log (auditd, format RAW maupun ENRICHED), mengelompokkan
// record per kejadian, lalu menilai eksekusi oleh user web dan perubahan pada
// file yang diawasi aturan audit (-k key).
type Audit struct {
	Log         string
	KeySeverity map[string]string // key -> "critical"|"warn"|"info"|"ignore"|"exec"; key tak dikenal -> "info"
	WebUsers    []string          // user yang menjalankan aplikasi web, mis. www-data
	PasswdPath  string            // "" = /etc/passwd; memetakan uid/auid ke nama bila field ENRICHED tidak ada
	Allow       []*regexp.Regexp  // cmdline yang wajar untuk user web
	Suspicious  []string          // nama program yang tidak pernah wajar untuk user web (sh, bash, curl, python, nc, ...)
	Interval    time.Duration
}

func (c *Audit) Name() string           { return "auditd" }
func (c *Audit) Every() time.Duration   { return c.Interval }
func (c *Audit) FromStartState() string { return fromStartTailState }

func (c *Audit) Collect(_ context.Context, state string, _ time.Time) ([]Observation, string, error) {
	r := c.newRun()
	next, err := tail([]string{c.Log}, state, func(_ string, line []byte) {
		r.line(string(line))
	})
	// Record satu kejadian ditulis bersamaan; kejadian yang terpotong antar
	// putaran jarang terjadi dan diterima sebagai batasan.
	r.flushAll()
	return r.observations(), next, err
}

func (c *Audit) passwd() string {
	if c.PasswdPath != "" {
		return c.PasswdPath
	}
	return "/etc/passwd"
}

// auditVal adalah nilai field mentah; q menandai nilai yang dikutip.
type auditVal struct {
	v string
	q bool
}

// str mendekode field string tak tepercaya: nilai tanpa kutip berupa hex
// (auditd meng-hex nilai yang berisi spasi/karakter khusus) atau (null).
func (a auditVal) str() string {
	if a.q {
		return a.v
	}
	if a.v == "(null)" || a.v == "(none)" || a.v == "?" {
		return ""
	}
	if len(a.v) >= 2 {
		if b, err := hex.DecodeString(a.v); err == nil {
			return string(b)
		}
	}
	return a.v
}

type auditField struct {
	k string
	v auditVal
}

// auditFields memecah `k=v k="v v" k='v'` tanpa pernah panik pada input aneh.
func auditFields(s string) []auditField {
	var out []auditField
	i := 0
	for i < len(s) && len(out) < maxAuditField {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		start := i
		for i < len(s) && s[i] != '=' && s[i] != ' ' {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] != '=' {
			continue // token tanpa '=': lewati
		}
		k := s[start:i]
		i++
		var v auditVal
		if i < len(s) && (s[i] == '"' || s[i] == '\'') {
			qc := s[i]
			i++
			end := strings.IndexByte(s[i:], qc)
			if end < 0 {
				end = len(s) - i
			}
			v = auditVal{v: s[i : i+end], q: true}
			i += end + 1
		} else {
			end := strings.IndexByte(s[i:], ' ')
			if end < 0 {
				end = len(s) - i
			}
			v = auditVal{v: s[i : i+end]}
			i += end
		}
		if k != "" {
			out = append(out, auditField{k, v})
		}
	}
	return out
}

func auditMap(fields []auditField) map[string]auditVal {
	m := make(map[string]auditVal, len(fields))
	for _, f := range fields {
		if _, dup := m[f.k]; !dup {
			m[f.k] = f.v
		}
	}
	return m
}

type auditPath struct {
	name, nametype string
}

// auditEvent menampung record-record dengan msg=audit(TS:SERIAL) yang sama.
type auditEvent struct {
	id        string
	records   int
	sys       map[string]auditVal // SYSCALL mentah
	sysEnr    map[string]auditVal // SYSCALL bagian ENRICHED (setelah GS)
	cfg       map[string]auditVal // CONFIG_CHANGE
	cfgEnr    map[string]auditVal
	hasExecve bool
	argc      int
	args      map[int]string
	proctitle string
	cwd       string
	paths     []auditPath
}

func (e *auditEvent) raw(k string) string {
	if v, ok := e.sys[k]; ok {
		return v.v
	}
	if v, ok := e.cfg[k]; ok {
		return v.v
	}
	return ""
}

func (e *auditEvent) str(k string) string {
	if v, ok := e.sys[k]; ok {
		return v.str()
	}
	if v, ok := e.cfg[k]; ok {
		return v.str()
	}
	return ""
}

func (e *auditEvent) enr(k string) string {
	if v, ok := e.sysEnr[k]; ok {
		return v.v
	}
	if v, ok := e.cfgEnr[k]; ok {
		return v.v
	}
	return ""
}

// key mengambil key aturan; beberapa key digabung dengan \x01 dan di-hex.
func (e *auditEvent) key() string {
	k := ""
	if v, ok := e.sys["key"]; ok {
		k = v.str()
	}
	if k == "" {
		if v, ok := e.cfg["key"]; ok {
			k = v.str()
		}
	}
	k, _, _ = strings.Cut(k, "\x01")
	return Clean(k, 64)
}

var x8664Syscalls = map[string]string{
	"1": "write", "2": "open", "44": "sendto", "59": "execve", "76": "truncate", "77": "ftruncate",
	"82": "rename", "84": "rmdir", "85": "creat", "87": "unlink", "90": "chmod", "91": "fchmod",
	"92": "chown", "93": "fchown", "94": "lchown", "105": "setuid", "106": "setgid",
	"113": "setreuid", "114": "setregid", "117": "setresuid", "119": "setresgid",
	"257": "openat", "260": "fchownat", "263": "unlinkat", "264": "renameat", "268": "fchmodat",
	"316": "renameat2", "322": "execveat", "437": "openat2",
}

// syscallName memakai SYSCALL= dari ENRICHED; untuk RAW hanya nomor x86_64.
func (e *auditEvent) syscallName() string {
	if n := e.enr("SYSCALL"); n != "" {
		return n
	}
	if arch := e.raw("arch"); arch != "" && arch != "c000003e" {
		return ""
	}
	return x8664Syscalls[e.raw("syscall")]
}

func (e *auditEvent) isExecve() bool {
	if e.hasExecve {
		return true
	}
	n := e.syscallName()
	return n == "execve" || n == "execveat"
}

func (e *auditEvent) argv() []string {
	if len(e.args) == 0 {
		return nil
	}
	n := e.argc
	for i := range e.args {
		if i+1 > n {
			n = i + 1
		}
	}
	n = min(n, maxAuditArgs)
	out := make([]string, 0, len(e.args))
	for i := 0; i < n; i++ {
		if a, ok := e.args[i]; ok {
			out = append(out, a)
		}
	}
	return out
}

func (e *auditEvent) cmdline() string {
	if args := e.argv(); len(args) > 0 {
		return strings.Join(args, " ")
	}
	if e.proctitle != "" {
		return e.proctitle
	}
	return e.str("exe")
}

// pathNames mengembalikan nama non-PARENT (maks 3, terpanjang dulu); bila
// semuanya PARENT, dipakai apa adanya.
func (e *auditEvent) pathNames() []string {
	var named, all []string
	for _, p := range e.paths {
		name := p.name
		if !strings.HasPrefix(name, "/") && e.cwd != "" {
			name = path.Join(e.cwd, name)
		}
		all = append(all, name)
		if p.nametype != "PARENT" {
			named = append(named, name)
		}
	}
	if len(named) == 0 {
		named = all
	}
	sort.SliceStable(named, func(i, j int) bool { return len(named[i]) > len(named[j]) })
	if len(named) > 3 {
		named = named[:3]
	}
	return named
}

type auditFinding struct {
	rule, key, actor, exe string
	sev                   event.Severity
	title                 string
	attrs                 map[string]any
	paths                 []string
	cmdline               string
}

type auditGroup struct {
	rep   auditFinding
	count int
	paths []string
	cmds  []string
}

type auditRun struct {
	c       *Audit
	names   map[string]string // uid -> nama
	web     map[string]bool
	susp    map[string]bool
	pending map[string]*auditEvent
	order   []string // urutan serial masuk (bisa berisi serial yang sudah selesai)
	groups  map[string]*auditGroup
	gorder  []string
	dropped int
}

func (c *Audit) newRun() *auditRun {
	r := &auditRun{
		c: c, names: readPasswd(c.passwd()), web: map[string]bool{}, susp: map[string]bool{},
		pending: map[string]*auditEvent{}, groups: map[string]*auditGroup{},
	}
	for _, u := range c.WebUsers {
		r.web[u] = true
	}
	for _, s := range c.Suspicious {
		r.susp[strings.ToLower(s)] = true
	}
	return r
}

func readPasswd(p string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(p)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 4<<20))
	for sc.Scan() && len(out) < 100000 {
		fields := strings.SplitN(sc.Text(), ":", 4)
		if len(fields) >= 3 && fields[0] != "" {
			if _, dup := out[fields[2]]; !dup {
				out[fields[2]] = fields[0]
			}
		}
	}
	return out
}

func (r *auditRun) line(s string) {
	m := auditHeader.FindStringSubmatchIndex(s)
	if m == nil {
		return
	}
	typ, id := s[m[2]:m[3]], s[m[4]:m[5]]
	rest, enriched, _ := strings.Cut(s[m[1]:], "\x1d")
	if typ == "EOE" {
		if ev := r.pending[id]; ev != nil {
			delete(r.pending, id)
			r.finish(ev)
		}
		return
	}
	ev := r.pending[id]
	if ev == nil {
		if len(r.pending) >= maxAuditPending {
			r.evictOldest()
		}
		ev = &auditEvent{id: id}
		r.pending[id] = ev
		r.order = append(r.order, id)
		if len(r.order) > 4*maxAuditPending {
			r.compactOrder()
		}
	}
	ev.records++
	if ev.records > maxAuditRecords {
		return
	}
	fields := auditFields(rest)
	switch typ {
	case "SYSCALL":
		ev.sys = auditMap(fields)
		ev.sysEnr = auditMap(auditFields(enriched))
	case "CONFIG_CHANGE":
		ev.cfg = auditMap(fields)
		ev.cfgEnr = auditMap(auditFields(enriched))
	case "EXECVE":
		ev.hasExecve = true
		for _, f := range fields {
			if f.k == "argc" {
				ev.argc, _ = strconv.Atoi(f.v.v)
				continue
			}
			if len(f.k) < 2 || f.k[0] != 'a' || strings.HasSuffix(f.k, "_len") {
				continue
			}
			num, _, _ := strings.Cut(f.k[1:], "[") // argumen panjang: a1[0]=..., a1[1]=...
			n, err := strconv.Atoi(num)
			if err != nil || n < 0 || n >= maxAuditArgs {
				continue
			}
			if ev.args == nil {
				ev.args = map[int]string{}
			}
			if len(ev.args[n]) < maxLineBytes {
				ev.args[n] += f.v.str()
			}
		}
	case "PROCTITLE":
		for _, f := range fields {
			if f.k == "proctitle" {
				ev.proctitle = strings.TrimSpace(strings.ReplaceAll(f.v.str(), "\x00", " "))
			}
		}
	case "CWD":
		for _, f := range fields {
			if f.k == "cwd" {
				ev.cwd = f.v.str()
			}
		}
	case "PATH":
		if len(ev.paths) >= maxAuditPaths {
			return
		}
		fm := auditMap(fields)
		if name := fm["name"].str(); name != "" {
			ev.paths = append(ev.paths, auditPath{name: name, nametype: fm["nametype"].v})
		}
	}
}

func (r *auditRun) evictOldest() {
	for len(r.order) > 0 {
		id := r.order[0]
		r.order = r.order[1:]
		if ev := r.pending[id]; ev != nil {
			delete(r.pending, id)
			r.finish(ev) // dinilai apa adanya, bukan dibuang diam-diam
			return
		}
	}
}

func (r *auditRun) compactOrder() {
	kept := r.order[:0]
	for _, id := range r.order {
		if r.pending[id] != nil {
			kept = append(kept, id)
		}
	}
	r.order = kept
}

func (r *auditRun) flushAll() {
	for _, id := range r.order {
		if ev := r.pending[id]; ev != nil {
			delete(r.pending, id)
			r.finish(ev)
		}
	}
	r.order = nil
}

// name memakai nama ENRICHED, lalu /etc/passwd, lalu angka apa adanya.
func (r *auditRun) name(enriched, num string) string {
	if enriched != "" && enriched != "unset" && !strings.HasPrefix(enriched, "unknown(") {
		return enriched
	}
	if n := r.names[num]; n != "" {
		return n
	}
	return num
}

func auditSeverity(s string) event.Severity {
	switch s {
	case "critical":
		return event.Critical
	case "warn", "warning":
		return event.Warn
	}
	return event.Info
}

func sevRank(s event.Severity) int {
	switch s {
	case event.Critical:
		return 3
	case event.Warn:
		return 2
	}
	return 1
}

var versionSuffix = regexp.MustCompile(`(\.[0-9]+)+$`)

// progNames menghasilkan kandidat nama program: python3.11 -> python3.11,
// python3, python; php8.2 -> php8.2, php8, php.
func progNames(p string) []string {
	b := strings.ToLower(strings.TrimPrefix(path.Base(p), "-"))
	if b == "" || b == "." || b == "/" {
		return nil
	}
	out := []string{b}
	v := versionSuffix.ReplaceAllString(b, "")
	if v != b && v != "" {
		out = append(out, v)
	}
	if d := strings.TrimRight(v, "0123456789"); d != v && d != "" {
		out = append(out, d)
	}
	return out
}

func auditVerb(syscall string) string {
	switch syscall {
	case "open", "openat", "openat2", "creat", "write":
		return "ditulis"
	case "rename", "renameat", "renameat2":
		return "diganti nama"
	case "unlink", "unlinkat", "rmdir":
		return "dihapus"
	case "chmod", "fchmod", "fchmodat", "chown", "fchown", "lchown", "fchownat":
		return "diubah izin"
	case "execve", "execveat":
		return "dijalankan"
	}
	return "diubah"
}

// auditText membersihkan string dari log (tak tepercaya) dan menyamarkan rahasia.
// Clean pertama tanpa pemotongan ketat agar token tidak terpotong sebelum disamarkan.
func auditText(s string, limit int) string {
	return Clean(redactSecrets(Clean(s, maxLineBytes)), limit)
}

func auditCmd(s string) string {
	return RedactCmd(redactSecrets(Clean(s, maxLineBytes)))
}

func shorten(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func (r *auditRun) finish(ev *auditEvent) {
	if f, ok := r.evaluate(ev); ok {
		r.add(f)
	}
}

func (r *auditRun) evaluate(ev *auditEvent) (auditFinding, bool) {
	if ev.sys == nil && ev.cfg == nil {
		return auditFinding{}, false // record USER_*/CRED_*/AVC dsb. tanpa SYSCALL
	}
	key := ev.key()
	rawExe := ev.str("exe")
	if (ev.cfg != nil || rawExe == "/usr/sbin/auditctl" || rawExe == "/sbin/auditctl") && !strings.HasPrefix(key, "audit_") {
		return auditFinding{}, false // pemuatan aturan audit yang rutin
	}
	mode := ""
	if key != "" {
		mode = strings.ToLower(r.c.KeySeverity[key])
		if mode == "" {
			mode = "info"
		}
	}
	if mode == "ignore" {
		return auditFinding{}, false
	}

	uidNum, auidNum := ev.raw("uid"), ev.raw("auid")
	uidName := r.name(ev.enr("UID"), uidNum)
	enrAuid := ev.enr("AUID")
	unset := auidNum == auidUnset || auidNum == "-1" || enrAuid == "unset" || (auidNum == "" && enrAuid == "")
	actor, auid := uidName, "unset"
	if !unset {
		auid = r.name(enrAuid, auidNum)
		actor = auid
	}
	if actor == "" {
		actor = "?"
	}
	isExec := ev.isExecve()
	web := isExec && r.web[uidName]
	if key == "" && !web {
		return auditFinding{}, false
	}

	exe := auditText(rawExe, maxAttr)
	comm := auditText(ev.str("comm"), 64)
	rawCmd := ev.cmdline()
	cmd := auditCmd(rawCmd)
	actorC, uidC, auidC := auditText(actor, 64), auditText(uidName, 64), auditText(auid, 64)
	var paths []string
	for _, p := range ev.pathNames() {
		paths = append(paths, auditText(p, maxAttr))
	}
	f := auditFinding{
		key: key, actor: actorC, exe: exe, paths: paths, cmdline: cmd,
		attrs: map[string]any{
			"key": key, "actor": actorC, "auid": auidC, "uid": uidC, "exe": exe, "comm": comm,
			"pid": Clean(ev.raw("pid"), 20), "ppid": Clean(ev.raw("ppid"), 20), "success": Clean(ev.raw("success"), 10),
		},
	}

	switch {
	case web:
		if AllowedCmd(r.c.Allow, Clean(rawCmd, maxLineBytes)) {
			return auditFinding{}, false
		}
		prog := ""
		suspicious := false
		var a0 string
		if args := ev.argv(); len(args) > 0 {
			a0 = args[0]
		}
		for _, p := range []string{a0, rawExe} {
			if p == "" {
				continue
			}
			if prog == "" {
				prog = path.Base(p)
			}
			for _, n := range progNames(p) {
				if r.susp[n] {
					suspicious, prog = true, path.Base(p)
				}
			}
			if suspicious {
				break
			}
		}
		progC := auditText(prog, 64)
		short := shorten(cmd, 80)
		f.rule = "audit.web_exec"
		switch {
		case suspicious && unset:
			f.sev = event.Critical
			f.title = uidC + " menjalankan " + progC + " tanpa sesi login (pola webshell/RCE lewat layanan web): " + short
		case suspicious:
			f.sev = event.Warn
			f.title = uidC + " menjalankan " + progC + " dari sesi cron/login milik " + auidC + ": " + short
		default:
			f.sev = event.Info
			f.title = uidC + " menjalankan perintah di luar daftar izin: " + short
		}
		// key dengan severity lebih tinggi tetap dihormati
		if ks := auditSeverity(mode); mode != "exec" && sevRank(ks) > sevRank(f.sev) {
			f.sev = ks
		}
	default:
		f.rule = "audit." + key
		f.sev = auditSeverity(mode)
		if key == "audit_tools" && isExec && readOnlyAuditctl.MatchString(cmd) {
			f.sev = event.Info // hanya membaca status/aturan, tidak mengubah apa pun
		} else if isRoutineWebSetuid(key, ev, rawExe, isExec) {
			f.sev = event.Info // lifecycle rutin worker web non-root (mis. php-fpm setuid(www-data))
		}
		var target, verb string
		switch {
		case ev.cfg != nil:
			target = "aturan audit"
			verb = "diubah (" + auditText(ev.cfg["op"].str(), 40) + ")"
		case isExec:
			target, verb = shorten(cmd, 80), "dijalankan"
		default:
			target, verb = exe, auditVerb(ev.syscallName())
			if len(paths) > 0 {
				target = paths[0]
			}
		}
		f.title = "auditd " + key + ": " + target + " " + verb + " oleh " + actorC
		via := comm
		if via == "" && exe != "" {
			via = path.Base(exe)
		}
		if via != "" {
			f.title += " lewat " + via
		}
	}
	if ev.raw("success") == "no" {
		f.title += " (gagal)"
	}
	return f, true
}

func addSample(list *[]string, s string) {
	if s == "" || len(*list) >= maxAuditSamples {
		return
	}
	for _, x := range *list {
		if x == s {
			return
		}
	}
	*list = append(*list, s)
}

// add menggabungkan kejadian dengan (rule, key, actor, exe) sama menjadi satu grup.
func (r *auditRun) add(f auditFinding) {
	k := f.rule + "|" + f.key + "|" + f.actor + "|" + f.exe
	g := r.groups[k]
	if g == nil {
		limit := maxAuditGroups
		if f.sev == event.Critical {
			limit *= 2
		}
		if len(r.groups) >= limit {
			r.dropped++
			return
		}
		g = &auditGroup{rep: f}
		r.groups[k] = g
		r.gorder = append(r.gorder, k)
	} else if sevRank(f.sev) > sevRank(g.rep.sev) {
		g.rep = f
	}
	g.count++
	for _, p := range f.paths {
		addSample(&g.paths, p)
	}
	addSample(&g.cmds, f.cmdline)
}

func (r *auditRun) observations() []Observation {
	keys := r.gorder
	dropped := r.dropped
	if len(keys) > maxAuditObs {
		sort.SliceStable(keys, func(i, j int) bool {
			return sevRank(r.groups[keys[i]].rep.sev) > sevRank(r.groups[keys[j]].rep.sev)
		})
		for _, k := range keys[maxAuditObs-1:] {
			dropped += r.groups[k].count
		}
		keys = keys[:maxAuditObs-1]
	}
	obs := make([]Observation, 0, len(keys)+1)
	for _, k := range keys {
		g := r.groups[k]
		attrs := make(map[string]any, len(g.rep.attrs)+4)
		for ak, av := range g.rep.attrs {
			attrs[ak] = av
		}
		attrs["count"] = g.count
		if len(g.paths) > 0 {
			attrs["paths"] = g.paths
		}
		if g.rep.cmdline != "" {
			attrs["cmdline"] = g.rep.cmdline
		}
		if len(g.cmds) > 1 {
			attrs["cmdlines"] = g.cmds
		}
		title := g.rep.title
		if g.count > 1 {
			title += " (" + strconv.Itoa(g.count) + " kali)"
		}
		obs = append(obs, Observation{
			Type: "audit", RuleID: g.rep.rule, Severity: g.rep.sev, Key: k,
			Title: Clean(title, maxTitle), Attributes: attrs,
		})
	}
	if dropped > 0 {
		obs = append(obs, Observation{
			Type: "audit", RuleID: "audit.overflow", Severity: event.Warn, Key: "audit.overflow",
			Title:      "auditd: " + strconv.Itoa(dropped) + " kejadian lain tidak ditampilkan (batas " + strconv.Itoa(maxAuditObs) + " observasi per putaran)",
			Attributes: map[string]any{"dropped": dropped},
		})
	}
	return obs
}

var auditSecretPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[A-Za-z0-9+/=\s]*(?:-----END [A-Z ]*PRIVATE KEY-----)?`), "***PRIVATE KEY***"},
	{regexp.MustCompile(`(?i)(VAULT_TOKEN|PGPASSWORD|MYSQL_PWD|AWS_SECRET_ACCESS_KEY)=\S+`), "${1}=***"},
	{regexp.MustCompile(`hvs\.[A-Za-z0-9_-]{8,}`), "hvs.***"},
	{regexp.MustCompile(`(?i)(bearer\s+)\S+`), "${1}***"},
	{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "AKIA***"},
	{regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`), "ghp_***"},
	{regexp.MustCompile(`xox[abp]-[A-Za-z0-9-]+`), "xox?-***"},
	{regexp.MustCompile(`(://)[^/\s:@]+:[^/\s@]*@`), "${1}***:***@"},
}

// redactSecrets menyamarkan token/kredensial yang pernah terlihat di proctitle
// audit (mis. token Vault). Dipakai sebelum RedactCmd/Clean memotong panjang.
func redactSecrets(s string) string {
	for _, p := range auditSecretPatterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

// isRoutineWebSetuid mendeteksi syscall setuid/setgid non-root dari daemon web sistem
// (mis. php-fpm8.2 memanggil setuid(33) saat sudah berjalan sebagai www-data).
// Eskalasi ke root (uid/euid/suid/argumen=0), execve, atau biner tak dikenal tetap Critical.
func isRoutineWebSetuid(key string, ev *auditEvent, rawExe string, isExec bool) bool {
	if isExec || (key != "www_setuid" && key != "web_setuid") {
		return false
	}
	sc := ev.syscallName()
	switch sc {
	case "setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid":
	default:
		return false
	}
	uid, euid, suid, fsuid := ev.raw("uid"), ev.raw("euid"), ev.raw("suid"), ev.raw("fsuid")
	if uid == "" || uid == "0" || euid == "" || euid == "0" || suid == "0" || fsuid == "0" {
		return false
	}
	a0 := strings.TrimPrefix(strings.ToLower(ev.raw("a0")), "0x")
	if a0 == "" || a0 == "0" {
		return false
	}
	if sc == "setreuid" || sc == "setregid" || sc == "setresuid" || sc == "setresgid" {
		a1 := strings.TrimPrefix(strings.ToLower(ev.raw("a1")), "0x")
		if a1 == "0" {
			return false
		}
	}
	if sc == "setresuid" || sc == "setresgid" {
		a2 := strings.TrimPrefix(strings.ToLower(ev.raw("a2")), "0x")
		if a2 == "0" {
			return false
		}
	}
	cleanExe := strings.TrimSuffix(rawExe, " (deleted)")
	switch path.Dir(cleanExe) {
	case "/usr/sbin", "/usr/bin", "/sbin", "/bin":
	default:
		return false
	}
	base := path.Base(cleanExe)
	comm := ev.str("comm")
	switch {
	case strings.HasPrefix(base, "php-fpm"), strings.HasPrefix(base, "uwsgi"):
		return true
	case base == "apache2", base == "httpd", base == "nginx", base == "lighttpd",
		base == "caddy", base == "cron", base == "crond", base == "fcgiwrap", base == "supervisord":
		return true
	case comm == "supervisord" && strings.HasPrefix(base, "python"):
		return true
	}
	return false
}
