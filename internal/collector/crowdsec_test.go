package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

const testCrowdSecKey = "s3cr3t-bouncer-key-XYZ"

// fakeLAPI mencatat permintaan dan menjawab sesuai handler per path+query.
type fakeLAPI struct {
	mu       sync.Mutex
	requests []string
	keys     []string
	respond  func(w http.ResponseWriter, r *http.Request)
}

func newFakeLAPI(t *testing.T, respond func(w http.ResponseWriter, r *http.Request)) (*fakeLAPI, *CrowdSec) {
	t.Helper()
	f := &fakeLAPI{respond: respond}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.URL.RequestURI())
		f.keys = append(f.keys, r.Header.Get("X-Api-Key"))
		f.mu.Unlock()
		f.respond(w, r)
	}))
	t.Cleanup(srv.Close)
	return f, &CrowdSec{LAPI: srv.URL + "/", APIKey: testCrowdSecKey, Interval: time.Minute}
}

func decision(id int, origin, scenario, value string) map[string]any {
	return map[string]any{"id": id, "origin": origin, "type": "ban", "scope": "Ip", "value": value,
		"duration": "3h59m12.5s", "scenario": scenario, "until": "2026-12-07T17:00:00Z"}
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Error(err)
	}
}

func TestCrowdSecStreamBaselineThenDelta(t *testing.T) {
	f, c := newFakeLAPI(t, nil)
	f.respond = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/decisions/stream" {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Query().Get("startup") {
		case "true":
			var news []map[string]any
			for i := 0; i < 15000; i++ {
				news = append(news, decision(i, "CAPI", "crowdsecurity/ssh-bf", fmt.Sprintf("198.51.%d.%d", i/256%256, i%256)))
			}
			news = append(news, decision(20000, "crowdsec", "crowdsecurity/http-probing", "192.0.2.1"))
			writeJSON(t, w, map[string]any{"new": news, "deleted": nil})
		case "false":
			writeJSON(t, w, map[string]any{"new": []map[string]any{
				decision(1, "crowdsec", "crowdsecurity/http-probing", "192.0.2.7"),
				decision(2, "crowdsec", "crowdsecurity/http-cve-2021-41773", "192.0.2.8"),
				decision(3, "cscli", "manual 'ban' from 'localhost'", "192.0.2.9"),
				decision(4, "CAPI", "crowdsecurity/ssh-bf", "192.0.2.10"),
				decision(5, "Lists", "firehol_cybercrime", "192.0.2.11"),
			}, "deleted": []map[string]any{decision(9, "crowdsec", "crowdsecurity/ssh-bf", "192.0.2.99")}})
		default:
			http.Error(w, "bad", http.StatusBadRequest)
		}
	}

	obs, state, err := c.Collect(context.Background(), "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 0 {
		t.Fatalf("baseline must not emit, got %d", len(obs))
	}
	if state == "" || f.requests[0] != "/v1/decisions/stream?startup=true" || f.keys[0] != testCrowdSecKey {
		t.Fatalf("state=%q requests=%v keys=%v", state, f.requests, f.keys)
	}

	obs, state2, err := c.Collect(context.Background(), state, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if state2 != state || f.requests[1] != "/v1/decisions/stream?startup=false" {
		t.Fatalf("state2=%q requests=%v", state2, f.requests)
	}
	want := map[string]struct {
		key string
		sev event.Severity
	}{
		"crowdsec.decision":         {"crowdsec.decision|crowdsecurity/http-probing", event.Info},
		"crowdsec.decision_exploit": {"crowdsec.decision_exploit|crowdsecurity/http-cve-2021-41773", event.Critical},
		"crowdsec.decision_manual":  {"crowdsec.decision_manual|manual 'ban' from 'localhost'", event.Info},
	}
	if len(obs) != 3 {
		t.Fatalf("want 3 observations, got %d: %+v", len(obs), obs)
	}
	for _, o := range obs {
		w, ok := want[o.RuleID]
		if !ok || o.Key != w.key || o.Severity != w.sev {
			t.Errorf("unexpected %s key=%q sev=%s", o.RuleID, o.Key, o.Severity)
		}
		if strings.Contains(o.Title+fmt.Sprint(o.Attributes), testCrowdSecKey) {
			t.Errorf("api key leaked: %+v", o)
		}
	}
	o := obs[0]
	if o.Title != "CrowdSec: ban Ip 192.0.2.7 selama 3h59m (crowdsecurity/http-probing)" {
		t.Errorf("title: %q", o.Title)
	}
	if o.Attributes["ip"] != "192.0.2.7" || o.Attributes["duration"] != "3h59m" || o.Attributes["origin"] != "crowdsec" ||
		o.Attributes["decision_id"] != int64(1) || o.Attributes["scope"] != "Ip" || o.Attributes["type"] != "ban" ||
		o.Attributes["reason"] == "" {
		t.Errorf("attributes: %v", o.Attributes)
	}
}

func TestCrowdSecNullArrays(t *testing.T) {
	_, c := newFakeLAPI(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"new":null,"deleted":null}`))
	})
	obs, _, err := c.Collect(context.Background(), crowdsecStreamState, time.Now())
	if err != nil || len(obs) != 0 {
		t.Fatalf("obs=%v err=%v", obs, err)
	}
	_, c = newFakeLAPI(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("null")) })
	obs, _, err = c.Collect(context.Background(), c.FromStartState(), time.Now())
	if err != nil || len(obs) != 0 {
		t.Fatalf("obs=%v err=%v", obs, err)
	}
}

func TestCrowdSecErrorsKeepState(t *testing.T) {
	status := http.StatusForbidden
	_, c := newFakeLAPI(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"access forbidden"}`, status)
	})
	for _, prev := range []string{"", crowdsecStreamState} {
		obs, state, err := c.Collect(context.Background(), prev, time.Now())
		if err == nil || obs != nil || state != prev {
			t.Fatalf("prev=%q: obs=%v state=%q err=%v", prev, obs, state, err)
		}
		if strings.Contains(err.Error(), testCrowdSecKey) || !strings.Contains(err.Error(), "cscli bouncers add") {
			t.Errorf("bad error: %v", err)
		}
	}
	status = http.StatusInternalServerError
	_, _, err := c.Collect(context.Background(), crowdsecStreamState, time.Now())
	if err == nil || !strings.Contains(err.Error(), "500") || strings.Contains(err.Error(), testCrowdSecKey) {
		t.Errorf("bad error: %v", err)
	}

	// Kesalahan transport (server mati) dan ctx yang dibatalkan.
	c.LAPI = "http://127.0.0.1:1"
	_, state, err := c.Collect(context.Background(), crowdsecStreamState, time.Now())
	if err == nil || state != crowdsecStreamState || strings.Contains(err.Error(), testCrowdSecKey) {
		t.Errorf("transport: state=%q err=%v", state, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := c.Collect(ctx, crowdsecStreamState, time.Now()); err == nil {
		t.Error("cancelled ctx should fail")
	}
}

func TestCrowdSecFromStartListsDecisions(t *testing.T) {
	f, c := newFakeLAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/decisions" {
			http.NotFound(w, r)
			return
		}
		writeJSON(t, w, []map[string]any{
			decision(1, "crowdsec", "crowdsecurity/http-probing", "192.0.2.7"),
			decision(2, "CAPI", "crowdsecurity/ssh-bf", "192.0.2.10"),
		})
	})
	state := c.FromStartState()
	obs, next, err := c.Collect(context.Background(), state, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].RuleID != "crowdsec.decision" || next != state {
		t.Fatalf("obs=%+v next=%q", obs, next)
	}
	for _, r := range f.requests {
		if strings.Contains(r, "stream") {
			t.Errorf("stream must not be touched in from-start mode: %v", f.requests)
		}
	}
	if len(f.requests) != 1 || f.keys[0] != testCrowdSecKey {
		t.Errorf("requests=%v", f.requests)
	}
}

func TestCrowdSecOverflow(t *testing.T) {
	_, c := newFakeLAPI(t, func(w http.ResponseWriter, r *http.Request) {
		var news []map[string]any
		for i := 0; i < 250; i++ {
			news = append(news, decision(i, "crowdsec", fmt.Sprintf("crowdsecurity/scan-%d", i%7), fmt.Sprintf("203.0.113.%d", i%250)))
		}
		news = append(news, decision(999, "crowdsec", "crowdsecurity/apache_log4j2_cve-2021-44228", "192.0.2.50"))
		writeJSON(t, w, map[string]any{"new": news})
	})
	obs, _, err := c.Collect(context.Background(), crowdsecStreamState, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != crowdsecMaxObs+1 {
		t.Fatalf("want %d observations, got %d", crowdsecMaxObs+1, len(obs))
	}
	if obs[0].RuleID != "crowdsec.decision_exploit" {
		t.Errorf("critical decision should be kept first, got %s", obs[0].RuleID)
	}
	last := obs[len(obs)-1]
	if last.RuleID != "crowdsec.overflow" || last.Severity != event.Warn || last.Attributes["remaining"] != 51 {
		t.Fatalf("overflow: %+v", last)
	}
	top := last.Attributes["top_scenarios"].(string)
	if strings.Count(top, "crowdsecurity/scan-") != 5 {
		t.Errorf("top_scenarios: %q", top)
	}
}

func TestCrowdSecCustomIgnoreAndClean(t *testing.T) {
	_, c := newFakeLAPI(t, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, map[string]any{"new": []map[string]any{
			decision(1, "CAPI", "crowdsecurity/ssh-bf", "192.0.2.10"),
			decision(2, "crowdsec", "evil\x1b[31m\nscenario"+strings.Repeat("x", 500), "192.0.2.11\r\n"),
		}})
	})
	c.IgnoreOrigins = []string{" crowdsec "}
	obs, _, err := c.Collect(context.Background(), crowdsecStreamState, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Attributes["origin"] != "CAPI" {
		t.Fatalf("obs=%+v", obs)
	}
	c.IgnoreOrigins = []string{}
	obs, _, _ = c.Collect(context.Background(), crowdsecStreamState, time.Now())
	if len(obs) != 2 {
		t.Fatalf("want 2, got %d", len(obs))
	}
	s := obs[1].Attributes["scenario"].(string)
	if strings.ContainsAny(s+obs[1].Title+obs[1].Attributes["ip"].(string), "\x1b\r\n") || len([]rune(s)) > 161 {
		t.Errorf("not cleaned: %q", s)
	}
}

func TestCrowdSecDuration(t *testing.T) {
	cases := map[string]string{
		"3h59m12.5s": "3h59m", "45.2s": "45s", "12m3s": "12m", "4h0m10s": "4h", "167h59m": "7d",
		"30h": "1d6h", "59m50s": "1h", "-5m": "-5m", "bogus": "bogus",
	}
	for in, want := range cases {
		if got := crowdsecDuration(in); got != want {
			t.Errorf("%s: want %s got %s", in, want, got)
		}
	}
}

func TestCrowdSecAlertEnrichmentAndFallback(t *testing.T) {
	credsPath := filepath.Join(t.TempDir(), "local_api_credentials.yaml")
	if err := os.WriteFile(credsPath, []byte("url: http://127.0.0.1:8080\nlogin: local-machine\npassword: 'secret-watcher-pw'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loginCalls := 0
	alertCalls := 0
	_, c := newFakeLAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("User-Agent"), "sentinel-guard/") {
			http.Error(w, "bad user agent", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/decisions/stream":
			writeJSON(t, w, map[string]any{"new": []map[string]any{
				decision(30005, "crowdsec", "crowdsecurity/ssh-bf", "198.51.100.1"),
				decision(30006, "crowdsec", "crowdsecurity/http-admin-interface-probing", "45.138.12.41"),
				decision(30007, "crowdsec", "crowdsecurity/http-probing", "198.51.100.2"),
			}})
		case "/v1/watchers/login":
			loginCalls++
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["machine_id"] != "local-machine" || body["password"] != "secret-watcher-pw" {
				http.Error(w, "bad creds", http.StatusUnauthorized)
				return
			}
			writeJSON(t, w, map[string]any{"token": fmt.Sprintf("jwt-token-%d", loginCalls)})
		case "/v1/alerts":
			alertCalls++
			ip := r.URL.Query().Get("ip")
			if ip == "45.138.12.41" && r.Header.Get("Authorization") == "Bearer jwt-token-1" {
				writeJSON(t, w, []map[string]any{{
					"id": 39, "scenario": "crowdsecurity/http-admin-interface-probing", "events_count": 3,
					"decisions": []map[string]any{{"id": 30006}},
					"source":    map[string]any{"cn": "LT"},
					"meta": []map[string]string{
						{"key": "method", "value": `["GET"]`},
						{"key": "status", "value": `["404"]`},
						{"key": "target_uri", "value": `["/admin/login?token=abc","/admin"]`},
					},
					"events": []map[string]any{{
						"meta": []map[string]string{{"key": "datasource_path", "value": "/var/log/nginx/app.access.log"}},
					}},
				}})
				return
			}
			// IP pertama/lain sengaja error agar memastikan fallback & lanjut ke IP berikutnya aman.
			http.Error(w, "alerts down", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	})
	c.AlertsCredsPath = credsPath

	obs, _, err := c.Collect(context.Background(), crowdsecStreamState, time.Now())
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	if len(obs) != 3 {
		t.Fatalf("want 3 obs, got %d", len(obs))
	}
	first := obs[1]
	if !strings.Contains(first.Title, "Pemindaian berulang ke halaman admin/login") || !strings.Contains(first.Title, "/admin/login?token=***") {
		t.Fatalf("title not enriched/redacted: %q", first.Title)
	}
	reason, _ := first.Attributes["reason"].(string)
	if !strings.Contains(reason, "3 event") || !strings.Contains(reason, "/admin/login?token=***") || strings.Contains(reason, "abc") {
		t.Errorf("reason invalid: %q", reason)
	}
	if first.Attributes["http_method"] != "GET" || first.Attributes["http_status"] != "404" ||
		first.Attributes["log_source"] != "/var/log/nginx/app.access.log" || first.Attributes["country"] != "LT" ||
		first.Attributes["events_count"] != 3 {
		t.Errorf("enriched attrs wrong: %+v", first.Attributes)
	}
	for _, idx := range []int{0, 2} {
		if obs[idx].Attributes["reason"] == "" {
			t.Errorf("fallback decision #%d still needs human reason: %+v", idx, obs[idx].Attributes)
		}
	}
}
