package config

// Key mendokumentasikan satu variabel konfigurasi. Daftar ini satu-satunya
// sumber kebenaran: dipakai untuk membuat sentinel.conf (init), memeriksa salah
// ketik (doctor), dan mengizinkan override lewat environment proses.
type Key struct {
	Name    string
	Default string // nilai yang ditulis init bila tidak ada hasil deteksi
	Help    string
	Secret  bool // nilai tidak pernah dicetak; boleh diganti NAME_FILE
	Group   string
}

// Keys berurutan sesuai tampilan di sentinel.conf.
var Keys = []Key{
	{Group: "Identitas", Name: "SENTINEL_HOST_LABEL", Help: "Nama host di pesan alert. Kosong = hostname."},
	{Group: "Identitas", Name: "SENTINEL_TZ", Default: "", Help: "Zona waktu pesan dan ringkasan, mis. Asia/Jakarta. Kosong = zona waktu host."},
	{Group: "Identitas", Name: "SENTINEL_STATE_DIR", Default: "/var/lib/sentinel-guard", Help: "Folder antrean dan state."},

	{Group: "Deteksi", Name: "SENTINEL_PROFILES", Default: "auto", Help: "Stack yang dipantau: auto, atau daftar linux,nginx,apache,php,laravel,node,python,java,docker. \"auto,-php\" membuang satu profil."},
	{Group: "Deteksi", Name: "SENTINEL_SOURCES", Default: "auto", Help: "Sumber aktif: auto, atau daftar ssh,persistence,process,listen,weblog,applog,auditd,crowdsec,vault. \"auto,-listen\" mematikan satu sumber."},
	{Group: "Deteksi", Name: "SENTINEL_RULES", Help: "Sebaiknya kosong: atur aturan di rules.conf (satu aturan per baris, # untuk mematikan). Diisi = menimpa rules.conf, format rule=info|warn|critical|off dipisah koma."},

	{Group: "Mode", Name: "SENTINEL_MODE", Default: "medium", Help: "Seberapa sering pesan dikirim. Critical dan aturan realtime (mis. login SSH) SELALU langsung dikirim di mode apa pun. low = warn hanya di ringkasan harian, kejadian berulang dirangkum tiap 60 menit. medium (bawaan) = warn digabung tiap 5 menit, berulang dirangkum tiap 30 menit. high = warn dalam 1 menit, berulang dirangkum tiap 10 menit."},
	{Group: "Rute dan ringkasan", Name: "SENTINEL_ROUTE_CRITICAL", Help: "Kosong = ikut mode. Saluran untuk critical: all, email, telegram, digest (gabungan dipisah koma)."},
	{Group: "Rute dan ringkasan", Name: "SENTINEL_ROUTE_WARN", Help: "Kosong = ikut mode. Saluran untuk warn."},
	{Group: "Rute dan ringkasan", Name: "SENTINEL_ROUTE_INFO", Help: "Kosong = ikut mode (ringkasan harian). Saluran untuk info."},
	{Group: "Rute dan ringkasan", Name: "SENTINEL_WARN_DELAY", Help: "Kosong = ikut mode. Alert warn ditahan selama ini lalu dikirim sebagai satu pesan gabungan, mis. 2m."},
	{Group: "Rute dan ringkasan", Name: "SENTINEL_COOLDOWN", Help: "Kosong = ikut mode. Alert serupa dalam jendela ini digabung; jumlahnya dilaporkan saat jendela berakhir, mis. 15m."},
	{Group: "Rute dan ringkasan", Name: "SENTINEL_DIGEST_AT", Default: "07:00", Help: "Jam ringkasan harian (HH:MM, zona SENTINEL_TZ), atau off."},

	{Group: "Telegram", Name: "TELEGRAM_BOT_TOKEN", Secret: true, Help: "Token bot dari @BotFather. Kosong = Telegram mati."},
	{Group: "Telegram", Name: "TELEGRAM_CHAT_ID", Help: "ID grup/chat tujuan (grup diawali -100)."},

	{Group: "Email (SMTP)", Name: "SMTP_HOST", Help: "Kosong = email mati. Pakai akun pengirim KHUSUS alert, bukan SMTP aplikasi."},
	{Group: "Email (SMTP)", Name: "SMTP_PORT", Help: "Kosong = 587 (starttls), 465 (tls), 25 (none)."},
	{Group: "Email (SMTP)", Name: "SMTP_TLS", Default: "starttls", Help: "starttls | tls | none (none hanya untuk relay lokal tanpa login)."},
	{Group: "Email (SMTP)", Name: "SMTP_USERNAME", Help: "Akun pengirim, mis. alamat Gmail khusus alert."},
	{Group: "Email (SMTP)", Name: "SMTP_PASSWORD", Secret: true, Help: "Gmail: app password 16 huruf tanpa spasi (bukan password akun)."},
	{Group: "Email (SMTP)", Name: "SMTP_FROM", Help: "Nama atau alamat pengirim. Kosong = Sentinel <SMTP_USERNAME>; nama saja (mis. Sentinel Guard) = nama itu dengan alamat SMTP_USERNAME."},
	{Group: "Email (SMTP)", Name: "SMTP_TO", Help: "Penerima, dipisah koma."},

	{Group: "Pemantau dari luar", Name: "DEADMAN_URL", Secret: true, Help: "URL ping HTTPS (mis. healthchecks.io). Bila agen mati, layanan itu yang memberi tahu. Sangat disarankan."},
	{Group: "Pemantau dari luar", Name: "SENTINEL_DEADMAN_EVERY", Default: "5m"},
	{Group: "Pemantau dari luar", Name: "WEBHOOK_URL", Help: "Opsional: kirim semua event (schema v1) ke penerima HTTPS."},
	{Group: "Pemantau dari luar", Name: "WEBHOOK_TOKEN", Secret: true},

	{Group: "SSH", Name: "SSH_AUTH_LOG", Default: "auto", Help: "auto = /var/log/auth.log, /var/log/secure, atau journald (host tanpa rsyslog)."},
	{Group: "SSH", Name: "SSH_KNOWN_KEYS", Default: "known_keys.txt", Help: "Daftar fingerprint key tim yang sah (relatif terhadap file ini). Buat dengan: sentinel keys"},

	{Group: "File penting", Name: "WATCH_CRITICAL", Help: "Tambahan glob file yang perubahannya critical, dipisah koma."},
	{Group: "File penting", Name: "WATCH_WARN", Help: "Tambahan glob file yang perubahannya warn."},
	{Group: "File penting", Name: "WATCH_IGNORE", Help: "Glob dari daftar bawaan yang tidak perlu dipantau."},
	{Group: "File penting", Name: "IOC_FILE_STRINGS", Help: "Teks penanda backdoor yang dicari di isi file pantauan (bukan regex), dipisah koma."},

	{Group: "Aplikasi web", Name: "WEB_USERS", Default: "auto", Help: "User yang menjalankan aplikasi web. auto = www-data/nginx/apache/http yang ada di host."},
	{Group: "Aplikasi web", Name: "WEB_EXEC_ALLOW", Help: "Perintah yang wajar dijalankan user web (wildcard pada baris perintah), mis. node /app/worker.js*,sh -c *artisan schedule:run*"},
	{Group: "Aplikasi web", Name: "WEBLOG_PATHS", Default: "auto", Help: "Glob access log format combined. auto = nginx/apache."},
	{Group: "Aplikasi web", Name: "WEBLOG_TRUSTED_IPS", Default: "auto", Help: "IP yang akses sensitifnya cukup masuk ringkasan (panggilan internal). auto = loopback + IP host. Webshell tetap critical."},
	{Group: "Aplikasi web", Name: "WEBLOG_IGNORE_IPS", Help: "IP yang diabaikan sepenuhnya (mis. monitor uptime)."},
	{Group: "Aplikasi web", Name: "WEBLOG_SCAN_THRESHOLD", Default: "600", Help: "Request per IP per menit sebelum dianggap pemindaian."},
	{Group: "Aplikasi web", Name: "WEBLOG_ENUM_THRESHOLD", Default: "60", Help: "Request ber-ID per IP per menit sebelum dianggap enumerasi."},
	{Group: "Aplikasi web", Name: "WEBLOG_ADMIN_PATHS", Help: "Tambahan aksi admin (wildcard \"METHOD /path\"), mis. POST /api/admin/*"},
	{Group: "Aplikasi web", Name: "IOC_WEB_PATHS", Help: "Path penanda penyerang (wildcard), mis. */a1b2c3d4.php,*/uploads/*.php"},
	{Group: "Aplikasi web", Name: "APPLOG_PATHS", Default: "auto", Help: "Glob log aplikasi Laravel. auto = /var/www dan /srv."},

	{Group: "auditd", Name: "AUDITD_LOG", Default: "/var/log/audit/audit.log"},
	{Group: "auditd", Name: "AUDITD_CRITICAL_KEYS", Help: "Key audit tambahan yang critical (mengganti bawaan untuk key yang sama)."},
	{Group: "auditd", Name: "AUDITD_WARN_KEYS"},
	{Group: "auditd", Name: "AUDITD_INFO_KEYS"},
	{Group: "auditd", Name: "AUDITD_IGNORE_KEYS", Help: "Key yang tidak dilaporkan. Bawaan: user_cmd (hanya untuk forensik)."},

	{Group: "CrowdSec", Name: "CROWDSEC_LAPI_URL", Default: "http://127.0.0.1:8080", Help: "Alamat API lokal CrowdSec. Bawaan sudah benar untuk instalasi standar."},
	{Group: "CrowdSec", Name: "CROWDSEC_API_KEY", Secret: true, Help: "Diisi otomatis oleh sentinel install bila CrowdSec sudah terpasang. Isi manual: jalankan  cscli bouncers add sentinel-guard -o raw  lalu  sentinel set CROWDSEC_API_KEY  dan tempel hasilnya. Key ini hanya bisa membaca keputusan CrowdSec, tidak bisa memblokir. Kosong = laporan CrowdSec mati."},
	{Group: "CrowdSec", Name: "CROWDSEC_ALERT_DETAILS", Default: "off", Help: "on = sertakan detail serangan (path, metode, jumlah event) di alert CrowdSec. Untuk itu Sentinel memakai kredensial mesin CrowdSec (/etc/crowdsec/local_api_credentials.yaml), yang bisa menulis ke CrowdSec, bukan hanya membaca. Sentinel hanya membaca alert."},
	{Group: "CrowdSec", Name: "CROWDSEC_IGNORE_ORIGINS", Default: "CAPI,lists", Help: "Asal keputusan yang tidak dilaporkan (blocklist komunitas)."},

	{Group: "Vault", Name: "VAULT_ADDR", Help: "Isi untuk memantau status seal HashiCorp Vault, mis. http://127.0.0.1:8200"},
}

var keyIndex = func() map[string]Key {
	m := make(map[string]Key, len(Keys))
	for _, k := range Keys {
		m[k.Name] = k
	}
	return m
}()

// KnownKey melaporkan apakah nama (atau NAME_FILE untuk rahasia) dikenal.
func KnownKey(name string) bool {
	if _, ok := keyIndex[name]; ok {
		return true
	}
	if base, ok := cutSuffix(name, "_FILE"); ok {
		return keyIndex[base].Secret
	}
	return false
}

func cutSuffix(s, suffix string) (string, bool) {
	if len(s) > len(suffix) && s[len(s)-len(suffix):] == suffix {
		return s[:len(s)-len(suffix)], true
	}
	return s, false
}

// KeyByName mengembalikan definisi variabel; NAME_FILE dikenali untuk rahasia.
func KeyByName(name string) (Key, bool) {
	if !KnownKey(name) {
		return Key{}, false
	}
	base, isFile := cutSuffix(name, "_FILE")
	for _, k := range Keys {
		if k.Name == name || (isFile && k.Name == base) {
			if isFile {
				return Key{Name: name, Group: k.Group}, true // path file, bukan rahasia
			}
			return k, true
		}
	}
	return Key{}, false
}
