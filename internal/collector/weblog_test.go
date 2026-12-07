package collector

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/config"
)

func newWebLog(t *testing.T, glob string) *WebLog {
	t.Helper()
	d := config.Defaults().Collectors.WebLog
	compile := func(p []string) []*regexpType {
		re, err := config.CompileAll(p)
		if err != nil {
			t.Fatal(err)
		}
		return re
	}
	return &WebLog{Globs: []string{glob}, IOC: compile(d.IOC), PHPAllow: compile(d.PHPAllow), SensitiveOK: compile(d.SensitiveOK),
		AdminAction: compile(d.AdminAction), ScanThreshold: 50, EnumThreshold: 20, IgnoreIPs: map[string]bool{"10.9.9.9": true}, Interval: time.Minute}
}

func line(ip, method, path string, status int) string {
	return fmt.Sprintf(`%s - - [06/Dec/2026:13:31:52 +0700] "%s %s HTTP/2.0" %d 123 "-" "curl/8.4.0"`+"\n", ip, method, path, status)
}

func TestWebLogIncidentPatterns(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "app.example.test.access.log")
	writeFile(t, log, "")
	c := newWebLog(t, filepath.Join(dir, "*access.log"))
	_, state, err := c.Collect(context.Background(), "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString(line("198.51.100.99", "POST", "/0977e30b.php", 404))     // webshell sudah ditutup
	b.WriteString(line("198.51.100.98", "POST", "/0977e30b.php", 404))     // -> agregat info
	b.WriteString(line("203.0.113.130", "POST", "/artx6c5mxtba.php", 200)) // webshell aktif
	b.WriteString(line("192.0.2.11", "GET", "/shell.php?cmd=id", 200))     // PHP lain dieksekusi
	b.WriteString(line("192.0.2.11", "GET", "/index.php?page=2", 200))     // diizinkan
	b.WriteString(line("203.0.113.231", "GET", "/backups?list-type=2&max-keys=1000", 200))
	b.WriteString(line("203.0.113.231", "GET", "/minio/admin/v3/info", 200)) // admin API MinIO
	b.WriteString(line("198.51.100.36", "POST", "/api/admin/users", 201))
	b.WriteString(line("198.51.100.36", "GET", "/sso/callback?token=13306%7Csecret", 302))
	b.WriteString(line("10.9.9.9", "POST", "/artx1.php", 200)) // IP diabaikan
	for i := 0; i < 25; i++ {
		b.WriteString(line("203.0.113.231", "GET", fmt.Sprintf("/api/v1/invoices/show?id=%08d-5abc-43e7-8037-767b29e1c64c", i), 200))
	}
	appendFile(t, log, b.String())
	obs, _, err := c.Collect(context.Background(), state, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, o := range obs {
		count[o.RuleID]++
		if strings.Contains(fmt.Sprint(o.Attributes), "secret") {
			t.Errorf("token value leaked in %s: %v", o.RuleID, o.Attributes)
		}
	}
	want := map[string]int{"web.ioc_hit": 1, "web.php_exec": 1, "web.sensitive_ok": 2, "web.admin_action": 1, "web.id_enum": 1, "web.ioc_blocked": 1}
	for rule, n := range want {
		if count[rule] != n {
			t.Errorf("%s: want %d got %d (all: %v)", rule, n, count[rule], count)
		}
	}
	if count["web.scan"] != 0 {
		t.Errorf("scan threshold should not fire: %v", count)
	}
}

func TestRedactPath(t *testing.T) {
	got := RedactPath("/sso/callback?token=13306%7Cabc&page=2&X-Amz-Signature=deadbeef")
	if strings.Contains(got, "abc") || strings.Contains(got, "deadbeef") || !strings.Contains(got, "page=2") {
		t.Fatalf("got %q", got)
	}
}

func TestAppLogRCEAndDecryptBurst(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "storage", "logs", "laravel.log")
	writeFile(t, log, "")
	d := config.Defaults().Collectors.AppLog
	rce, _ := config.CompileAll(d.RCE)
	c := &AppLog{Globs: []string{filepath.Join(dir, "storage", "logs", "laravel*.log")}, RCE: rce, DecryptThreshold: 3, Interval: time.Minute}
	_, state, _ := c.Collect(context.Background(), "", time.Now())
	appendFile(t, log, `[2026-12-06 13:08:25] production.ERROR: system(): Argument #2 ($result_code) must be passed by reference {"exception":"..."}
#9 /var/www/dashboard/vendor/laravel/framework/src/Illuminate/Session/Store.php(101): Illuminate\Routing\PendingResourceRegistration->__destruct()
[2026-11-28 00:19:13] production.ERROR: The payload is invalid. {"exception":"[object] (Illuminate\\Contracts\\Encryption\\DecryptException(code: 0)"}
[2026-11-28 00:19:14] production.ERROR: The payload is invalid.
[2026-11-28 00:19:15] production.ERROR: The MAC is invalid.
`)
	obs, _, err := c.Collect(context.Background(), state, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]int{}
	for _, o := range obs {
		rules[o.RuleID]++
	}
	if rules["applog.rce_signature"] != 2 || rules["applog.decrypt_burst"] != 1 {
		t.Fatalf("got %v", rules)
	}
}
