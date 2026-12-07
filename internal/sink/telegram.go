package sink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const telegramLimit = 4000

type Telegram struct {
	token, chatID string
	base          string
	client        *http.Client
}

// NewTelegram membuat sink Telegram. base kosong = https://api.telegram.org.
func NewTelegram(token, chatID, base string, client *http.Client) *Telegram {
	if base == "" {
		base = "https://api.telegram.org"
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &Telegram{token: token, chatID: chatID, base: strings.TrimSuffix(base, "/"), client: client}
}

func (t *Telegram) Name() string { return "telegram" }

// Send mengirim teks polos. Token berada di path URL, jadi error transport tidak
// pernah diteruskan apa adanya.
func (t *Telegram) Send(ctx context.Context, subject, body string) error {
	text := subject + "\n\n" + body
	if r := []rune(text); len(r) > telegramLimit {
		text = string(r[:telegramLimit]) + "\n…(dipotong, lihat email untuk detail)"
	}
	payload, err := json.Marshal(map[string]any{
		"chat_id": t.chatID, "text": text, "disable_web_page_preview": true,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.base+"/bot"+t.token+"/sendMessage", bytes.NewReader(payload))
	if err != nil {
		return errors.New("telegram: invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return errors.New("telegram: timeout")
		}
		return errors.New("telegram: transport error")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("telegram: HTTP %d", resp.StatusCode)
	}
	return nil
}

// Deadman melakukan ping ke URL pemantau eksternal (mis. healthchecks.io).
// Bila agen mati atau host diambil alih dan agen dihentikan, ping berhenti
// dan layanan eksternal yang mengirim peringatan.
type Deadman struct {
	URL    string
	Client *http.Client
}

func (d *Deadman) Ping(ctx context.Context, healthy bool, summary string) error {
	client := d.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	url := strings.TrimSuffix(d.URL, "/")
	if !healthy {
		url += "/fail"
	}
	if len(summary) > 1000 {
		summary = summary[:1000]
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(summary))
	if err != nil {
		return errors.New("deadman: invalid URL")
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("deadman: transport error")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("deadman: HTTP %d", resp.StatusCode)
	}
	return nil
}
