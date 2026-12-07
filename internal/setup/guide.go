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
	InstallDir = "/opt/sentinel-guard"
	BinPath    = InstallDir + "/sentinel"
	LinkPath   = "/usr/local/bin/sentinel"
	UnitPath   = "/etc/systemd/system/sentinel-guard.service"
	StateDir   = "/var/lib/sentinel-guard"
	Service    = "sentinel-guard"
	GuideName  = "PANDUAN.md"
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

// RenderGuide membuat PANDUAN.md khusus host: lokasi, perintah harian, dan alur.
func RenderGuide(cfg config.Config, version string, now time.Time) string {
	env := cfg.Path
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	channels := "BELUM ADA (temuan hanya tersimpan di server)"
	if len(cfg.Notify.Channels) > 0 {
		channels = strings.Join(cfg.Notify.Channels, ", ")
	}
	p("# Sentinel Guard di %s\n\n", cfg.HostLabel)
	p("Dibuat otomatis oleh `sentinel install` (versi %s) pada %s. Diperbarui setiap install/upgrade; jangan diedit.\n\n",
		version, now.In(cfg.Location).Format("2006-01-02 15:04 MST"))

	p("## Lokasi\n| Apa | Di mana |\n|---|---|\n")
	p("| Konfigurasi (satu-satunya) | `%s` |\n", env)
	p("| Key SSH tim yang sah | `%s` |\n", cfg.Collectors.SSH.KnownKeysFile)
	p("| Program | `%s` (perintah `sentinel`) |\n", BinPath)
	p("| Service systemd | `%s` |\n", Service)
	p("| Antrean dan state | `%s` |\n", cfg.StateDir)
	p("| Panduan ini | `%s` |\n\n", guidePath(env))

	p("## Status saat dipasang\n")
	p("- Profil: %s\n- Sumber aktif: %s\n- Saluran: %s\n", strings.Join(cfg.Profiles, ", "), strings.Join(cfg.Sources, ", "), channels)
	p("- Ringkasan harian: %s\n\n", digestText(cfg))

	p("## Perintah harian\n```sh\n")
	p("systemctl status %s          # jalan atau tidak\n", Service)
	p("journalctl -u %s -f          # log agen\n", Service)
	p("systemctl restart %s         # muat ulang setelah ubah konfigurasi\n", Service)
	p("systemctl stop %s            # hentikan sementara (start untuk menyalakan)\n", Service)
	p("sentinel silence 30m deploy           # mode senyap 1m-24h: hanya critical yang dikirim\n")
	p("sentinel silence off                  # akhiri mode senyap\n")
	p("sentinel doctor                       # periksa konfigurasi dan koneksi\n")
	p("sentinel test-notify                  # kirim pesan uji\n")
	p("```\n\n")

	p("## Mengubah konfigurasi\n")
	p("Paling mudah dengan `sentinel set` (memeriksa nilai, menyimpan salinan .bak, lalu restart otomatis):\n```sh\n")
	p("sentinel set SMTP_HOST=smtp.gmail.com SMTP_USERNAME=alert@contoh.com SMTP_TO=tim@contoh.com\n")
	p("sentinel set SMTP_PASSWORD             # rahasia: diminta tanpa ditampilkan\n")
	p("sentinel set TELEGRAM_BOT_TOKEN        # lalu: sentinel set TELEGRAM_CHAT_ID=-100123...\n")
	p("sentinel set SENTINEL_RULES=ssh.login.known=warn\n")
	p("```\n")
	p("Atau edit langsung: `nano %s`, lalu `sentinel doctor && systemctl restart %s`. Semua variabel ada di file itu beserta penjelasannya.\n\n", env, Service)

	p("## Key SSH tim\n```sh\nsentinel keys                        # daftar key di authorized_keys (dikenal/BELUM)\nsentinel keys trust <fingerprint>    # setujui setelah dicek dengan pemiliknya\n```\n")
	p("Login atau key baru di luar daftar = alert critical.\n\n")

	p("## Cara kerja\n```\n")
	p("sumber di server  ->  aturan & severity  ->  rute                       ->  saluran\n")
	p("ssh, file penting,     critical             critical: segera              email / Telegram\n")
	p("proses, port, log      warn                 warn: digabung tiap %s\n", cfg.Notify.WarnDelay)
	p("web/aplikasi,          info                 info: ringkasan harian\n")
	p("auditd, crowdsec\n```\n")
	p("- Kejadian serupa dalam %s dikirim sekali; sisanya dihitung dan dilaporkan sebagai \"Masih berlangsung (+N)\".\n", cfg.Notify.Cooldown)
	p("- Pengiriman gagal dicoba ulang otomatis dan bertahan saat restart.\n")
	p("- Beban dibatasi systemd: Nice=10, IO idle, CPU maks 10%%, RAM maks 128 MB.\n\n")

	p("## Upgrade dan copot\n```sh\n")
	p("./sentinel install          # dari binary baru: mengganti program, konfigurasi tidak disentuh\n")
	p("sentinel uninstall          # hapus service dan program; konfigurasi dan data tetap\n")
	p("sentinel uninstall -purge   # hapus semuanya, termasuk konfigurasi, data, aturan auditd, bouncer CrowdSec\n")
	p("```\n")
	return b.String()
}

func guidePath(envPath string) string {
	dir := envPath
	if i := strings.LastIndex(dir, "/"); i >= 0 {
		dir = dir[:i]
	}
	return dir + "/" + GuideName
}

// GuidePath mengembalikan lokasi PANDUAN.md di samping sentinel.env.
func GuidePath(envPath string) string { return guidePath(envPath) }

func digestText(cfg config.Config) string {
	if cfg.Notify.DigestHour < 0 {
		return "mati"
	}
	return fmt.Sprintf("%02d:%02d %s", cfg.Notify.DigestHour, cfg.Notify.DigestMinute, cfg.Location)
}
