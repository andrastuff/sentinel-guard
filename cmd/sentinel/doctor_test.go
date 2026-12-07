package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/config"
	"github.com/andrastuff/sentinel-guard/internal/event"
	"github.com/andrastuff/sentinel-guard/internal/setup"
	"github.com/andrastuff/sentinel-guard/internal/spool"
)

func TestDoctorWarnsOnStaleKnownKeyAndHonorsAuthorizedKeys2(t *testing.T) {
	root := t.TempDir()
	// Kasus nyata: key lama yusril masih tercatat untuk root di known_keys.txt setelah dihapus dari authorized_keys,
	// sedangkan key alice masih aktif di /home/alice/.ssh/authorized_keys2.
	yusrilFP := "SHA256:YusrilOldRemovedFingerprint1234567890"
	aliceKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMvM8Q0n9R3X6X2cJ3Z8uN1y9Y2L0x7T1oK1v8p2z3B9 alice@host"
	aliceFP, _, ok := collector.FingerprintAuthorizedKey(aliceKey)
	if !ok {
		t.Fatal("failed to parse fixture key")
	}

	rootAuth := filepath.Join(root, "root", ".ssh", "authorized_keys")
	aliceAuth2 := filepath.Join(root, "home", "alice", ".ssh", "authorized_keys2")
	for p, content := range map[string]string{
		rootAuth:   "# key yusril sudah dihapus\n",
		aliceAuth2: aliceKey + "\n",
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	knownPath := filepath.Join(root, "known_keys.txt")
	if err := os.WriteFile(knownPath, []byte(
		yusrilFP+" yusril (akun root)\n"+
			aliceFP+" alice (akun alice)\n",
	), 0600); err != nil {
		t.Fatal(err)
	}

	var cfg config.Config
	cfg.Collectors.SSH.KnownKeysFile = knownPath

	var out bytes.Buffer
	authPaths := setup.SSHAuthorizedKeyPaths(root)
	reportSSHKeyStatus(cfg, authPaths, authPaths, &out)
	got := out.String()

	if !strings.Contains(got, "PERINGATAN") || !strings.Contains(got, yusrilFP) || !strings.Contains(got, "yusril") {
		t.Fatalf("expected stale key warning for yusril, got:\n%s", got)
	}
	if strings.Contains(got, aliceFP) {
		t.Fatalf("active key in authorized_keys2 must not trigger stale warning, got:\n%s", got)
	}
}

func TestRunRecentJSONAndText(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "spool.db")
	ctx := context.Background()
	q, err := spool.Open(ctx, dbPath, 1024*1024, 72*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	body, _ := json.Marshal(map[string]any{"attributes": map[string]any{"ip": "203.0.113.9", "user": "root"}})
	if err := q.Commit(ctx, spool.Batch{
		History: []spool.HistoryEntry{
			{EventID: "ev-1", OccurredAt: now.Add(-10 * time.Minute), RuleID: "ssh.login.unknown_key", Type: "ssh_login", Severity: "critical", Title: "Login SSH root tidak dikenal", Body: body},
			{EventID: "ev-2", OccurredAt: now.Add(-5 * time.Minute), RuleID: "web.scan", Type: "web", Severity: "warn", Title: "Pemindaian web", Body: body},
		},
	}, now); err != nil {
		t.Fatal(err)
	}
	q.Close()

	cfg := config.Defaults()
	cfg.HostLabel = "gajian-prod"
	cfg.StateDir = dir
	cfg.Mode = "medium"
	cfg.Location = time.UTC
	cfg.Collectors.SSH.Enabled = true
	cfg.Collectors.SSH.AuthLog = "journald"

	var jsonOut, jsonErr bytes.Buffer
	code := runRecent(cfg, recentOpts{Since: now.Add(-24 * time.Hour), Until: now, Severity: "critical", JSON: true, Now: now}, &jsonOut, &jsonErr)
	if code != 0 {
		t.Fatalf("runRecent json failed (%d): %s", code, jsonErr.String())
	}
	var parsed recentOutput
	if err := json.Unmarshal(jsonOut.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, jsonOut.String())
	}
	if parsed.Host != "gajian-prod" || parsed.SSHSource != "journald" || len(parsed.Items) != 1 || parsed.Items[0].RuleID != "ssh.login.unknown_key" {
		t.Fatalf("unexpected recent json payload: %+v", parsed)
	}

	var textOut, textErr bytes.Buffer
	code = runRecent(cfg, recentOpts{Since: now.Add(-24 * time.Hour), Until: now, JSON: false, Now: now}, &textOut, &textErr)
	if code != 0 {
		t.Fatalf("runRecent text failed (%d): %s", code, textErr.String())
	}
	if !strings.Contains(textOut.String(), "ssh.login.unknown_key") || !strings.Contains(textOut.String(), "web.scan") {
		t.Fatalf("expected both findings in text output:\n%s", textOut.String())
	}
}

func TestParseSinceAndUntilSpecificDates(t *testing.T) {
	wib := time.FixedZone("WIB", 7*3600)
	now := time.Date(2026, 12, 8, 1, 30, 0, 0, wib)

	sDay, err := parseSinceTime("2026-12-07", now, wib)
	if err != nil || !sDay.Equal(time.Date(2026, 12, 7, 0, 0, 0, 0, wib)) {
		t.Fatalf("date since got %v err %v", sDay, err)
	}
	uDay, err := parseUntilTime("2026-12-07", now, wib)
	if err != nil || uDay.Hour() != 23 || uDay.Minute() != 59 || uDay.Second() != 59 {
		t.Fatalf("date until end-of-day got %v err %v", uDay, err)
	}
	sDT, err := parseSinceTime("2026-12-07 14:15", now, wib)
	if err != nil || !sDT.Equal(time.Date(2026, 12, 7, 14, 15, 0, 0, wib)) {
		t.Fatalf("datetime since got %v err %v", sDT, err)
	}
	sRFC, err := parseSinceTime("2026-12-07T07:00:00Z", now, wib)
	if err != nil || !sRFC.Equal(time.Date(2026, 12, 7, 7, 0, 0, 0, time.UTC)) {
		t.Fatalf("RFC3339 since got %v err %v", sRFC, err)
	}
	sRel, err := parseSinceTime("7d", now, wib)
	if err != nil || !sRel.Equal(now.Add(-7*24*time.Hour)) {
		t.Fatalf("7d since got %v err %v", sRel, err)
	}
}

func TestSyncManagedPersistenceBaseline(t *testing.T) {
	dir := t.TempDir()
	etcDir := filepath.Join(dir, "etc")
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(etcDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	confPath := filepath.Join(etcDir, "sentinel.conf")
	guidePath := filepath.Join(etcDir, "PANDUAN.md")
	agentGuidePath := filepath.Join(etcDir, "AGENT.md")
	knownPath := filepath.Join(etcDir, "known_keys.txt")
	if err := os.WriteFile(confPath, []byte("SENTINEL_MODE=medium\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(guidePath, []byte("panduan v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(knownPath, []byte(""), 0600); err != nil {
		t.Fatal(err)
	}

	p := &collector.Persistence{
		Watch:         []collector.WatchRule{{Glob: filepath.Join(etcDir, "*"), Severity: event.Critical}},
		KnownKeysFile: knownPath,
		Interval:      time.Minute,
	}
	_, initialState, err := p.Collect(context.Background(), "", time.Now())
	if err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(stateDir, "spool.db")
	q, err := spool.Open(context.Background(), dbPath, 1024*1024, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.SetCursor(context.Background(), "collector.persistence", initialState); err != nil {
		t.Fatal(err)
	}
	q.Close()

	// Simulasi upgrade mengubah PANDUAN.md dan menambahkan AGENT.md.
	if err := os.WriteFile(guidePath, []byte("panduan v2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agentGuidePath, []byte("agent v2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	cfg.StateDir = stateDir
	cfg.Spool.MaxBytes = 1024 * 1024
	cfg.Spool.MaxAge = time.Hour
	if err := syncManagedPersistenceBaseline(cfg, confPath, guidePath, agentGuidePath); err != nil {
		t.Fatal(err)
	}

	q2, err := spool.Open(context.Background(), dbPath, cfg.Spool.MaxBytes, cfg.Spool.MaxAge)
	if err != nil {
		t.Fatal(err)
	}
	syncedState, err := q2.Cursor(context.Background(), "collector.persistence")
	q2.Close()
	if err != nil {
		t.Fatal(err)
	}

	obs, _, err := p.Collect(context.Background(), syncedState, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 0 {
		t.Fatalf("expected 0 alerts after syncManagedPersistenceBaseline, got %+v", obs)
	}
}
