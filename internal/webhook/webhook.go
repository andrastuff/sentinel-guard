// Package webhook delivers bounded batches to a Sentinel receiver.
package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/spool"
)

type Client struct {
	url   string
	token func() (string, error)
	http  http.Client
}

type Failure struct {
	Status     int
	RetryAfter time.Duration
}

func (f *Failure) Error() string {
	if f.Status == http.StatusUnauthorized || f.Status == http.StatusForbidden {
		return fmt.Sprintf("receiver rejected webhook credentials (HTTP %d)", f.Status)
	}
	return fmt.Sprintf("receiver returned HTTP %d", f.Status)
}

func (f *Failure) InvalidPayload() bool {
	switch f.Status {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return true
	default:
		return false
	}
}

func New(url string, token func() (string, error), timeout time.Duration, transport http.RoundTripper) *Client {
	return &Client{url: url, token: token, http: http.Client{
		Timeout: timeout, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Send expects a 2xx response only after the receiver has durably accepted the whole batch.
func (c *Client) Send(ctx context.Context, items []spool.Item) error {
	events := make([]json.RawMessage, len(items))
	for i, item := range items {
		events[i] = item.Body
	}
	body, err := json.Marshal(struct {
		Events []json.RawMessage `json:"events"`
	}{Events: events})
	if err != nil {
		return err
	}
	token, err := c.token()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid webhook request URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("webhook transport: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return &Failure{Status: resp.StatusCode, RetryAfter: retryAfter(resp.Header.Get("Retry-After"), time.Now())}
}

func retryAfter(value string, now time.Time) time.Duration {
	const maximum = 24 * time.Hour
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil && seconds >= 0 {
		return time.Duration(min(seconds, int64(maximum/time.Second))) * time.Second
	}
	if date, err := http.ParseTime(value); err == nil {
		return min(maximum, max(0, date.Sub(now)))
	}
	return 0
}
