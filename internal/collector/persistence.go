package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

const (
	maxHashBytes      = 1024 * 1024
	maxPersistedFiles = 5000
)

type WatchRule struct {
	Glob     string
	Severity event.Severity
	ScanIOC  bool
}

// Persistence membandingkan hash file sensitif dengan baseline.
type Persistence struct {
	Watch         []WatchRule
	IOC           []*regexp.Regexp
	KnownKeysFile string
	Interval      time.Duration
}

type persistState struct {
	Init  bool                 `json:"init"`
	Files map[string]filePrint `json:"files"`
}

type filePrint struct {
	Hash  string `json:"h"`
	Size  int64  `json:"s"`
	Mode  uint32 `json:"m"`
	Owner int64  `json:"u"`
}

func (c *Persistence) Name() string         { return "persistence" }
func (c *Persistence) Every() time.Duration { return c.Interval }

func (c *Persistence) Collect(_ context.Context, raw string, _ time.Time) ([]Observation, string, error) {
	var prev persistState
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &prev)
	}
	known, err := LoadKnownKeys(c.KnownKeysFile)
	if err != nil {
		return nil, raw, err
	}
	cur := map[string]filePrint{}
	rules := map[string]WatchRule{}
	for _, w := range c.Watch {
		matches, _ := filepath.Glob(w.Glob)
		for _, m := range matches {
			if _, seen := rules[m]; seen || len(rules) >= maxPersistedFiles {
				continue
			}
			rules[m] = w
		}
	}
	var obs []Observation
	paths := make([]string, 0, len(rules))
	for p := range rules {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, path := range paths {
		w := rules[path]
		fp, content, err := fingerprintFile(path, w.ScanIOC || isAuthorizedKeys(path))
		if err != nil {
			continue // file hilang/tidak terbaca di antara glob dan open
		}
		cur[path] = fp
		old, existed := prev.Files[path]
		changed := existed && old != fp
		added := !existed && prev.Init
		if changed || added {
			kind := "modified"
			if added {
				kind = "added"
			}
			obs = append(obs, Observation{
				Type: "persistence", RuleID: "persistence." + kind, Severity: w.Severity,
				Key:   "persistence." + kind + "|" + path,
				Title: "File sensitif " + map[string]string{"added": "baru", "modified": "berubah"}[kind] + ": " + Clean(path, 160),
				Attributes: map[string]any{
					"path": Clean(path, maxAttr), "change": kind, "size": fp.Size,
					"mode": strconv.FormatUint(uint64(fp.Mode), 8), "owner_uid": fp.Owner,
					"sha256_prefix": fp.Hash[:16], "previous_sha256_prefix": prefix(old.Hash),
				},
			})
		}
		// IOC dan key asing diperiksa pada baseline maupun saat berubah.
		if content != nil && (changed || added || !existed) {
			if w.ScanIOC {
				if idx := matchAny(c.IOC, string(content)); idx >= 0 {
					obs = append(obs, Observation{
						Type: "persistence", RuleID: "persistence.ioc", Severity: event.Critical,
						Key:   "persistence.ioc|" + path + "|" + fp.Hash,
						Title: "Pola webshell/backdoor ditemukan di " + Clean(path, 160),
						Attributes: map[string]any{
							"path": Clean(path, maxAttr), "ioc_index": idx + 1, "sha256_prefix": fp.Hash[:16],
						},
					})
				}
			}
			if isAuthorizedKeys(path) && len(known) > 0 {
				if unknown := unknownKeys(content, known); len(unknown) > 0 {
					obs = append(obs, Observation{
						Type: "persistence", RuleID: "persistence.ssh_key_unknown", Severity: event.Critical,
						Key:   "persistence.ssh_key_unknown|" + path + "|" + fp.Hash,
						Title: "Key SSH tidak dikenal di " + Clean(path, 160),
						Attributes: map[string]any{
							"path": Clean(path, maxAttr), "unknown_keys": unknown,
						},
					})
				}
			}
		}
	}
	if prev.Init {
		for path := range prev.Files {
			if _, ok := cur[path]; !ok {
				sev := event.Warn
				if w, ok := ruleFor(c.Watch, path); ok {
					sev = w.Severity
				}
				obs = append(obs, Observation{
					Type: "persistence", RuleID: "persistence.removed", Severity: sev,
					Key:        "persistence.removed|" + path,
					Title:      "File sensitif dihapus: " + Clean(path, 160),
					Attributes: map[string]any{"path": Clean(path, maxAttr), "change": "removed"},
				})
			}
		}
	} else {
		obs = append(obs, Observation{
			Type: "persistence", RuleID: "persistence.baseline", Severity: event.Info,
			Key:        "persistence.baseline",
			Title:      "Baseline file sensitif dibuat (" + strconv.Itoa(len(cur)) + " file)",
			Attributes: map[string]any{"files": len(cur)},
		})
	}
	out, _ := json.Marshal(persistState{Init: true, Files: cur})
	return obs, string(out), nil
}

// FileHashes mencatat hash SHA-256 isi file saat ini ("" bila file tidak ada
// atau tidak terbaca). Dipakai sentinel install sebelum menulis apa pun.
func FileHashes(paths []string) map[string]string {
	out := make(map[string]string, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		if fp, _, err := fingerprintFile(p, false); err == nil {
			out[p] = fp.Hash
		} else {
			out[p] = ""
		}
	}
	return out
}

// RefreshPersistenceBaseline memperbarui baseline hash persistence hanya untuk
// path yang diberikan (mis. saat `sentinel install` meng-upgrade binary/panduan).
// File lain tidak disentuh agar perubahan di luar upgrade tetap terdeteksi.
//
// before (opsional) berisi hash tiap path sebelum install menulis apa pun. Path
// yang isinya sebelum install sudah berbeda dari baseline dilewati: perubahan itu
// bukan buatan install (mis. konfigurasi diubah diam-diam sebelum upgrade), jadi
// daemon harus tetap melaporkannya.
func RefreshPersistenceBaseline(raw string, paths []string, before map[string]string) (string, bool) {
	if strings.TrimSpace(raw) == "" {
		return "", false
	}
	var st persistState
	if json.Unmarshal([]byte(raw), &st) != nil || !st.Init || st.Files == nil {
		return "", false
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		if before != nil {
			if prev, ok := before[p]; ok && prev != st.Files[p].Hash {
				continue
			}
		}
		if fp, _, err := fingerprintFile(p, false); err == nil {
			st.Files[p] = fp
		} else if os.IsNotExist(err) {
			delete(st.Files, p)
		}
	}
	out, err := json.Marshal(st)
	if err != nil {
		return "", false
	}
	return string(out), true
}

func prefix(h string) string {
	if len(h) >= 16 {
		return h[:16]
	}
	return ""
}

func ruleFor(watch []WatchRule, path string) (WatchRule, bool) {
	for _, w := range watch {
		if ok, _ := filepath.Match(w.Glob, path); ok {
			return w, true
		}
	}
	return WatchRule{}, false
}

func isAuthorizedKeys(path string) bool {
	return strings.HasPrefix(filepath.Base(path), "authorized_keys")
}

// fingerprintFile menghitung sha256 (maks 1 MiB pertama + ukuran) dan, bila
// diminta, mengembalikan isi yang terbaca untuk pemeriksaan pola.
func fingerprintFile(path string, keepContent bool) (filePrint, []byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return filePrint{}, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return filePrint{}, nil, os.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, maxHashBytes))
	if err != nil {
		return filePrint{}, nil, err
	}
	h := sha256.New()
	h.Write(data)
	h.Write([]byte(strconv.FormatInt(info.Size(), 10)))
	fp := filePrint{Hash: hex.EncodeToString(h.Sum(nil)), Size: info.Size(), Mode: uint32(info.Mode().Perm() | info.Mode()&os.ModeSetuid), Owner: ownerOf(info)}
	if !keepContent {
		data = nil
	}
	return fp, data, nil
}

func unknownKeys(content []byte, known KnownKeys) []map[string]string {
	var out []map[string]string
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 16*1024), 64*1024)
	for scanner.Scan() && len(out) < 20 {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fp, comment, ok := FingerprintAuthorizedKey(line)
		if !ok {
			continue
		}
		if _, isKnown := known[fp]; !isKnown {
			out = append(out, map[string]string{"fingerprint": fp, "comment": comment})
		}
	}
	return out
}
