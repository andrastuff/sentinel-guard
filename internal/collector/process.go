package collector

import (
	"bufio"
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

const (
	maxProcScan   = 20000
	maxTmpEntries = 5000
	maxTmpDepth   = 3
)

// Process mengambil snapshot /proc. Batas: proses yang hidup lebih singkat
// dari interval bisa terlewat.
type Process struct {
	ProcRoot   string
	PasswdPath string
	WatchUsers []string
	Allow      []*regexp.Regexp
	// Suspicious: nama program yang selalu critical bila dijalankan user web.
	// Program lain di luar Allow dilaporkan sebagai warn.
	Suspicious []string
	TmpDirs    []string
	Interval   time.Duration
}

func (c *Process) Name() string         { return "process" }
func (c *Process) Every() time.Duration { return c.Interval }

func (c *Process) Collect(ctx context.Context, state string, _ time.Time) ([]Observation, string, error) {
	uids := lookupUIDs(c.passwd(), c.WatchUsers)
	entries, err := os.ReadDir(c.ProcRoot)
	if err != nil {
		return nil, state, err
	}
	var obs []Observation
	scanned := 0
	for _, e := range entries {
		if ctx.Err() != nil || scanned >= maxProcScan {
			break
		}
		pid := e.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		scanned++
		dir := filepath.Join(c.ProcRoot, pid)
		uid := procUID(filepath.Join(dir, "status"))
		cmd := procCmdline(filepath.Join(dir, "cmdline"))
		if cmd == "" {
			continue // thread kernel atau proses sudah selesai
		}
		exe, _ := os.Readlink(filepath.Join(dir, "exe"))
		exe = strings.TrimSuffix(exe, " (deleted)")
		if exe != "" && c.inTmp(exe) {
			obs = append(obs, Observation{
				Type: "process", RuleID: "process.tmp_exec", Severity: event.Critical,
				Key:   "process.tmp_exec|" + exe,
				Title: "Proses berjalan dari direktori sementara: " + Clean(exe, 120),
				Attributes: map[string]any{
					"pid": pid, "uid": uid, "exe": Clean(exe, maxAttr), "cmdline": RedactCmd(cmd),
				},
			})
			continue
		}
		if user, watched := uids[uid]; watched && matchAny(c.Allow, cmd) < 0 {
			short := cmd
			if len(short) > 80 {
				short = short[:80]
			}
			sev := event.Warn
			if IsSuspicious(c.Suspicious, exe, cmd) {
				sev = event.Critical
			}
			obs = append(obs, Observation{
				Type: "process", RuleID: "process.unexpected_user", Severity: sev,
				Key:   "process.unexpected_user|" + user + "|" + exe + "|" + short,
				Title: "Proses tak terduga milik " + user + ": " + RedactCmd(short),
				Attributes: map[string]any{
					"pid": pid, "user": user, "uid": uid, "exe": Clean(exe, maxAttr), "cmdline": RedactCmd(cmd),
				},
			})
		}
	}
	obs = append(obs, c.setuidInTmp()...)
	return obs, state, nil
}

func (c *Process) passwd() string {
	if c.PasswdPath != "" {
		return c.PasswdPath
	}
	return "/etc/passwd"
}

func (c *Process) inTmp(path string) bool {
	for _, d := range c.TmpDirs {
		if path == d || strings.HasPrefix(path, strings.TrimSuffix(d, "/")+"/") {
			return true
		}
	}
	return false
}

func (c *Process) setuidInTmp() []Observation {
	var obs []Observation
	count := 0
	for _, root := range c.TmpDirs {
		base := strings.Count(filepath.Clean(root), string(filepath.Separator))
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			count++
			if count > maxTmpEntries {
				return filepath.SkipAll
			}
			if d.IsDir() {
				if strings.Count(filepath.Clean(path), string(filepath.Separator))-base >= maxTmpDepth {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := d.Info()
			if err != nil || !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid) == 0 {
				return nil
			}
			obs = append(obs, Observation{
				Type: "process", RuleID: "process.tmp_setuid", Severity: event.Critical,
				Key:   "process.tmp_setuid|" + path,
				Title: "File setuid/setgid di direktori sementara: " + Clean(path, 160),
				Attributes: map[string]any{
					"path": Clean(path, maxAttr), "size": info.Size(), "owner_uid": ownerOf(info),
					"mode": info.Mode().String(),
				},
			})
			return nil
		})
	}
	return obs
}

func lookupUIDs(passwdPath string, users []string) map[string]string {
	out := map[string]string{}
	if len(users) == 0 {
		return out
	}
	want := map[string]bool{}
	for _, u := range users {
		want[u] = true
	}
	f, err := os.Open(passwdPath)
	if err != nil {
		return out
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) > 2 && want[fields[0]] {
			out[fields[2]] = fields[0]
		}
	}
	return out
}

func procUID(statusPath string) string {
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				return f[0] // real uid
			}
		}
	}
	return ""
}

func procCmdline(path string) string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return ""
	}
	if len(data) > 4096 {
		data = data[:4096]
	}
	return strings.TrimSpace(string(bytes.ReplaceAll(data, []byte{0}, []byte{' '})))
}

// IsSuspicious memeriksa exe dan argumen pertama baris perintah terhadap
// daftar program mencurigakan (shell, alat jaringan, interpreter, recon).
// Nama berversi dinormalkan: python3.11 -> python3 -> python, php8.2 -> php.
func IsSuspicious(list []string, exe, cmdline string) bool {
	want := map[string]bool{}
	for _, s := range list {
		want[strings.ToLower(s)] = true
	}
	cands := progNames(exe)
	if f := strings.Fields(cmdline); len(f) > 0 {
		cands = append(cands, progNames(f[0])...)
	}
	for _, n := range cands {
		if want[n] {
			return true
		}
	}
	return false
}
