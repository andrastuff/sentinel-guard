package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/rules"
)

const silenceFile = "silence.json"

// SetSilence mengaktifkan mode senyap sampai until. Hanya alert critical yang
// dikirim selama mode ini; sisanya tetap tercatat di ringkasan harian.
func SetSilence(stateDir string, until time.Time, reason string) error {
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return err
	}
	raw, err := json.Marshal(rules.Silence{Until: until.UTC(), Reason: reason})
	if err != nil {
		return err
	}
	tmp := filepath.Join(stateDir, silenceFile+".tmp")
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(stateDir, silenceFile))
}

// ClearSilence mematikan mode senyap.
func ClearSilence(stateDir string) error {
	err := os.Remove(filepath.Join(stateDir, silenceFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// SilenceReader membaca mode senyap dari state_dir. Mode yang sudah lewat
// dianggap mati.
func SilenceReader(stateDir string) func(time.Time) (rules.Silence, bool) {
	return func(now time.Time) (rules.Silence, bool) {
		raw, err := os.ReadFile(filepath.Join(stateDir, silenceFile))
		if err != nil || len(raw) > 4096 {
			return rules.Silence{}, false
		}
		var s rules.Silence
		if json.Unmarshal(raw, &s) != nil || !now.Before(s.Until) {
			return rules.Silence{}, false
		}
		return s, true
	}
}
