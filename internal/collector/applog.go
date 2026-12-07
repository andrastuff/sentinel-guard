package collector

import (
	"bytes"
	"context"
	"regexp"
	"strconv"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

var decryptLine = regexp.MustCompile(`DecryptException|The MAC is invalid|The payload is invalid`)

// AppLog membaca log aplikasi (Laravel) untuk jejak RCE dan cookie palsu.
type AppLog struct {
	Globs            []string
	RCE              []*regexp.Regexp
	DecryptThreshold int
	Interval         time.Duration
}

func (c *AppLog) Name() string           { return "applog" }
func (c *AppLog) Every() time.Duration   { return c.Interval }
func (c *AppLog) FromStartState() string { return fromStartTailState }

func (c *AppLog) Collect(_ context.Context, state string, _ time.Time) ([]Observation, string, error) {
	var obs []Observation
	decrypt := map[string]int{}
	seen := map[string]bool{}
	next, err := tail(c.Globs, state, func(file string, line []byte) {
		if idx := matchAny(c.RCE, string(line)); idx >= 0 {
			key := "applog.rce_signature|" + file + "|" + strconv.Itoa(idx)
			if seen[key] {
				return // satu stack trace bisa memuat beberapa baris yang cocok
			}
			seen[key] = true
			obs = append(obs, Observation{
				Type: "app_log", RuleID: "applog.rce_signature", Severity: event.Critical, Key: key,
				Title: "Jejak eksekusi perintah/gadget chain di log aplikasi " + Clean(file, 120),
				Attributes: map[string]any{
					"file": Clean(file, maxAttr), "pattern_index": idx + 1,
					"excerpt": Clean(string(bytes.TrimSpace(line)), maxAttr),
				},
			})
			return
		}
		if decryptLine.Match(line) {
			decrypt[file]++
		}
	})
	for file, n := range decrypt {
		if n >= c.DecryptThreshold {
			obs = append(obs, Observation{
				Type: "app_log", RuleID: "applog.decrypt_burst", Severity: event.Warn,
				Key:        "applog.decrypt_burst|" + file,
				Title:      strconv.Itoa(n) + " DecryptException dalam satu interval (kemungkinan cookie/payload palsu) di " + Clean(file, 120),
				Attributes: map[string]any{"file": Clean(file, maxAttr), "count": n},
			})
		}
	}
	return obs, next, err
}
