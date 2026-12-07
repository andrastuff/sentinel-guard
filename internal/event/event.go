// Package event mendefinisikan kontrak event v1 (lihat schemas/event.v1.json).
package event

import "time"

const SchemaVersion = 1

type Severity string

const (
	Info     Severity = "info"
	Warn     Severity = "warn"
	Critical Severity = "critical"
)

// Event adalah satu kejadian dari sensor/aturan lokal.
// host_id dan received_at ditetapkan penerima, bukan agen.
type Event struct {
	SchemaVersion int            `json:"schema_version"`
	EventID       string         `json:"event_id"`
	Type          string         `json:"type"`
	RuleID        string         `json:"rule_id"`
	RuleVersion   int            `json:"rule_version,omitempty"`
	Severity      Severity       `json:"severity"`
	OccurredAt    time.Time      `json:"occurred_at"`
	BootID        string         `json:"boot_id"`
	Sequence      uint64         `json:"sequence"`
	Attributes    map[string]any `json:"attributes"`
}
