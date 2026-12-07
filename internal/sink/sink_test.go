package sink

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andrastuff/sentinel-guard/internal/config"
)

func TestTelegramSendAndErrorsHideToken(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bot123:SECRET/sendMessage" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
	}))
	defer srv.Close()
	tg := NewTelegram("123:SECRET", "-100", srv.URL, nil)
	if err := tg.Send(context.Background(), "subj", strings.Repeat("x", 5000)); err != nil {
		t.Fatal(err)
	}
	if got["chat_id"] != "-100" || len([]rune(got["text"].(string))) > 4100 {
		t.Fatalf("payload %v", len(got["text"].(string)))
	}
	bad := NewTelegram("123:SECRET", "-100", "http://127.0.0.1:1", nil)
	if err := bad.Send(context.Background(), "s", "b"); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("error must not contain token: %v", err)
	}
}

func TestEmailMessageHeadersAndDotStuffing(t *testing.T) {
	e := NewEmail(config.Email{From: "Sentinel <alert@example.test>", To: []string{"a@example.test"}})
	msg := string(e.message("[Sentinel][CRITICAL] web-01: Login SSH root — loopback", "baris1\n.\nbaris3"))
	if !strings.Contains(msg, "Subject: =?utf-8?q?") || !strings.Contains(msg, "\r\n..\r\n") || !strings.Contains(msg, "@example.test>") {
		t.Fatalf("message:\n%s", msg)
	}
}

func TestDeadmanFailSuffix(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { paths = append(paths, r.URL.Path) }))
	defer srv.Close()
	d := &Deadman{URL: srv.URL + "/ping/abc"}
	_ = d.Ping(context.Background(), true, "ok")
	_ = d.Ping(context.Background(), false, "ssh=error")
	if strings.Join(paths, ",") != "/ping/abc,/ping/abc/fail" {
		t.Fatalf("paths %v", paths)
	}
}

func TestEnvelopeStripsDisplayName(t *testing.T) {
	if got := envelope("Sentinel Guard <alert@example.test>"); got != "alert@example.test" {
		t.Fatalf("envelope %q", got)
	}
	if got := headerAddr("Sentinel Guard <alert@example.test>"); got != `"Sentinel Guard" <alert@example.test>` {
		t.Fatalf("header %q", got)
	}
}
