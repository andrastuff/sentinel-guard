package config

import (
	"fmt"
	"strings"
	"time"
)

// Mode adalah preset kepekaan. Variabel rute/jeda/aturan yang diisi eksplisit
// tetap menang atas preset.
type Mode struct {
	Name, Summary       string
	RouteWarn           string
	WarnDelay, Cooldown time.Duration
	Rules               map[string]string
}

// Modes: low (tenang), medium (bawaan), high (ketat).
var Modes = map[string]Mode{
	"low": {Name: "low", Summary: "tenang: warn dan info hanya di ringkasan harian; kejadian berulang dirangkum tiap 60 menit",
		RouteWarn: "digest", WarnDelay: 2 * time.Minute, Cooldown: time.Hour},
	"medium": {Name: "medium", Summary: "seimbang: warn digabung tiap 5 menit; kejadian berulang dirangkum tiap 30 menit",
		RouteWarn: "all", WarnDelay: 5 * time.Minute, Cooldown: 30 * time.Minute},
	"high": {Name: "high", Summary: "ketat: warn dikirim dalam 1 menit; kejadian berulang dirangkum tiap 10 menit",
		RouteWarn: "all", WarnDelay: time.Minute, Cooldown: 10 * time.Minute},
}

// ModeNames dalam urutan tampil.
var ModeNames = []string{"low", "medium", "high"}

func parseMode(v string) (Mode, error) {
	if v = strings.ToLower(strings.TrimSpace(v)); v == "" {
		v = "medium"
	}
	m, ok := Modes[v]
	if !ok {
		return Mode{}, fmt.Errorf("SENTINEL_MODE must be %s", strings.Join(ModeNames, ", "))
	}
	return m, nil
}

func modeRules(v string) map[string]string {
	m, err := parseMode(v)
	if err != nil {
		return nil
	}
	return m.Rules
}
