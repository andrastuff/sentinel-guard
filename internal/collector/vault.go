package collector

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

// Vault memeriksa status seal HashiCorp Vault lewat endpoint tanpa auth
// /v1/sys/seal-status.
type Vault struct {
	Addr     string
	Interval time.Duration
	Client   *http.Client
}

func (c *Vault) Name() string         { return "vault" }
func (c *Vault) Every() time.Duration { return c.Interval }

func (c *Vault) Collect(ctx context.Context, prev string, _ time.Time) ([]Observation, string, error) {
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	status := "down"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.Addr, "/")+"/v1/sys/seal-status", nil)
	if err != nil {
		return nil, prev, err
	}
	if resp, err := client.Do(req); err == nil {
		var body struct {
			Sealed      bool `json:"sealed"`
			Initialized bool `json:"initialized"`
		}
		if resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&body) == nil {
			status = "unsealed"
			if body.Sealed {
				status = "sealed"
			}
		}
		resp.Body.Close()
	}
	attrs := map[string]any{"addr": Clean(c.Addr, 120), "status": status, "previous": prev}
	switch {
	case status == "sealed":
		return []Observation{{Type: "service", RuleID: "service.vault_sealed", Severity: event.Critical,
			Key: "service.vault_sealed", Title: "Vault dalam keadaan SEALED (aplikasi tidak bisa membaca secret)", Attributes: attrs}}, status, nil
	case status == "down":
		return []Observation{{Type: "service", RuleID: "service.vault_unreachable", Severity: event.Warn,
			Key: "service.vault_unreachable", Title: "Vault tidak bisa dihubungi di " + Clean(c.Addr, 80), Attributes: attrs}}, status, nil
	case prev == "sealed" || prev == "down":
		return []Observation{{Type: "recovery", RuleID: "service.vault_recovered", Severity: event.Warn,
			Key: "service.vault_recovered", Title: "Vault kembali normal (unsealed)", Attributes: attrs}}, status, nil
	}
	return nil, status, nil
}
