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
	"low": {Name: "low", Summary: "tenang: hanya critical yang dikirim langsung; warn dan info masuk ringkasan harian",
		RouteWarn: "digest", WarnDelay: 2 * time.Minute, Cooldown: time.Hour},
	"medium": {Name: "medium", Summary: "seimbang: critical segera, warn digabung tiap 2 menit, info di ringkasan harian",
		RouteWarn: "all", WarnDelay: 2 * time.Minute, Cooldown: 15 * time.Minute},
	"high": {Name: "high", Summary: "ketat: critical dan warn segera, kejadian berulang dilaporkan lebih sering, setiap login SSH tim dikirim",
		RouteWarn: "all", WarnDelay: 30 * time.Second, Cooldown: 5 * time.Minute,
		Rules: map[string]string{"ssh.login.known": "warn"}},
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
