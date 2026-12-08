package setup

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/config"
)

// Lokasi pemasangan standar.
const (
	InstallDir     = "/opt/sentinel-guard"
	BinPath        = InstallDir + "/sentinel"
	LinkPath       = "/usr/local/bin/sentinel"
	UnitPath       = "/etc/systemd/system/sentinel-guard.service"
	StateDir       = "/var/lib/sentinel-guard"
	Service        = "sentinel-guard"
	GuideName      = "PANDUAN.md"
	AgentGuideName = "AGENT.md"
)

// QuoteEnv menulis nilai agar terbaca kembali persis sama oleh config.LoadEnv
// (yang tidak mengenal escape): tanpa kutip bila aman, lalu "..." atau '...'.
func QuoteEnv(v string) (string, error) {
	if strings.ContainsAny(v, "\r\n") {
		return "", errors.New("nilai tidak boleh berisi baris baru")
	}
	if v == "" || (!strings.ContainsAny(v, " \t#\"'") && strings.TrimSpace(v) == v) {
		return v, nil
	}
	if !strings.Contains(v, `"`) {
		return `"` + v + `"`, nil
	}
	if !strings.Contains(v, "'") {
		return "'" + v + "'", nil
	}
	return "", errors.New("nilai berisi tanda kutip tunggal dan ganda sekaligus; simpan lewat NAMA_FILE")
}

// SetEnvValue mengganti baris NAME=... terakhir yang aktif di isi file .env, atau
// menambahkannya di akhir. Komentar dan baris lain tidak diubah.
func SetEnvValue(content, name, value string) (string, error) {
	q, err := QuoteEnv(value)
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimRight(content, "\n"), "\n")
	re := regexp.MustCompile(`^\s*(export\s+)?` + regexp.QuoteMeta(name) + `\s*=`)
	at := -1
	for i, l := range lines {
		if re.MatchString(l) {
			at = i
		}
	}
	if at >= 0 {
		lines[at] = name + "=" + q
	} else {
		if len(lines) == 1 && lines[0] == "" {
			lines = nil
		}
		lines = append(lines, name+"="+q)
	}
	return strings.Join(lines, "\n") + "\n", nil
}

// RenderGuide membuat PANDUAN.md untuk host: status host ini di atas, lalu isi
// README (satu sumber panduan, ikut di dalam binary).
func RenderGuide(cfg config.Config, version string, now time.Time, readme string) string {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	channels := "BELUM ADA (temuan hanya tersimpan di server; lihat \"Setelah instalasi\")"
	if len(cfg.Notify.Channels) > 0 {
		channels = strings.Join(cfg.Notify.Channels, ", ")
	}
	p("<!-- Dibuat otomatis oleh sentinel install (versi %s) pada %s. Ditulis ulang setiap install/upgrade; jangan diedit. -->\n\n",
		version, now.In(cfg.Location).Format("2006-01-02 15:04 MST"))
	p("# Sentinel Guard di %s\n\n", cfg.HostLabel)
	p("| Status saat dipasang | |\n|---|---|\n")
	p("| Konfigurasi | `%s` |\n", cfg.Path)
	p("| Mode | %s: %s |\n", cfg.Mode, config.Modes[cfg.Mode].Summary)
	p("| Saluran | %s |\n", channels)
	p("| Sumber aktif | %s |\n", strings.Join(cfg.Sources, ", "))
	p("| Stack terdeteksi | %s |\n", strings.Join(cfg.Profiles, ", "))
	p("| Ringkasan harian | %s |\n\n", digestText(cfg))
	p("Status terkini: `sentinel doctor`. Panduan lengkap di bawah.\n\n---\n\n")
	b.WriteString(readme)
	return b.String()
}

func guidePath(envPath string) string {
	dir := envPath
	if i := strings.LastIndex(dir, "/"); i >= 0 {
		dir = dir[:i]
	}
	return dir + "/" + GuideName
}

// GuidePath mengembalikan lokasi PANDUAN.md di samping sentinel.conf.
func GuidePath(envPath string) string { return guidePath(envPath) }

// AgentGuidePath mengembalikan lokasi AGENT.md di samping sentinel.conf.
func AgentGuidePath(envPath string) string { return guidePathFor(envPath, AgentGuideName) }

func guidePathFor(envPath, name string) string {
	dir := envPath
	if i := strings.LastIndex(dir, "/"); i >= 0 {
		dir = dir[:i]
	}
	return dir + "/" + name
}

// RenderAgentGuide membuat AGENT.md untuk host: konteks host ini di atas, lalu panduan AI agent.
func RenderAgentGuide(cfg config.Config, version string, now time.Time, agentDoc string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- Dibuat otomatis oleh sentinel install (versi %s) pada %s. -->\n\n",
		version, now.In(cfg.Location).Format("2006-01-02 15:04 MST"))
	fmt.Fprintf(&b, "# Konteks Host: %s\n\n", cfg.HostLabel)
	fmt.Fprintf(&b, "- Konfigurasi: `%s`\n", cfg.Path)
	fmt.Fprintf(&b, "- State & spool: `%s`\n", cfg.StateDir)
	fmt.Fprintf(&b, "- Mode: `%s` | Sumber aktif: `%s`\n\n---\n\n", cfg.Mode, strings.Join(cfg.Sources, ", "))
	b.WriteString(agentDoc)
	return b.String()
}

func digestText(cfg config.Config) string {
	if cfg.Notify.DigestHour < 0 {
		return "mati"
	}
	return fmt.Sprintf("%02d:%02d %s", cfg.Notify.DigestHour, cfg.Notify.DigestMinute, cfg.Location)
}
