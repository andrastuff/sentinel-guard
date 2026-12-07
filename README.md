# sentinel-guard

Agen keamanan host Linux yang ringan. Satu binary Go + service systemd. Sentinel membaca sumber yang sudah ada di server (log SSH, log web, file penting, proses, auditd, CrowdSec), menilai dengan aturan deterministik (tanpa LLM), lalu **merangkum** dan mengirim alert ke **Telegram** dan/atau **email**. Webhook (mis. platform SOAR/AI) opsional.

Status: 0.2.0-dev. Diuji dengan unit test dan pada log insiden nyata di host Ubuntu 22.04 (mode `scan-once`, tanpa mengirim).

## Cara kerja singkat
```
sumber (otomatis menyala bila ada di host)          rute per severity            saluran
  ssh, persistence, process, listen,        ->   critical -> segera      ->   Telegram
  weblog, applog, auditd, crowdsec, vault        warn     -> digabung 2m       email
                                                 info     -> ringkasan harian  webhook, dead-man
```
- **Satu file konfigurasi**: `/etc/sentinel-guard/sentinel.env`. Semua punya nilai bawaan; yang wajib diisi hanya saluran (Telegram dan/atau SMTP).
- **Deteksi otomatis**: profil stack (`linux, nginx, apache, php, laravel, node, python, java, docker`) dan sumber yang tersedia dikenali saat start. Daftar bisa diubah dengan `auto,-nama` atau `auto,+nama`.
- **Tidak berisik**: alert serupa dalam `SENTINEL_COOLDOWN` digabung, lalu satu pesan "Masih berlangsung (+N)" dikirim saat jendela berakhir. Warn ditahan `SENTINEL_WARN_DELAY` agar beberapa temuan jadi satu pesan. Info hanya masuk ringkasan harian.
- **Mode senyap** saat deploy/maintenance: hanya critical yang dikirim.

## Pasang
Dari mesin lokal (butuh Go dan akses SSH ke host):
```sh
scripts/deploy.sh root@<host> --dry-run        # lihat rencana
scripts/deploy.sh root@<host>                  # build linux, kirim, pasang; host baru menjalankan "sentinel init"
scripts/deploy.sh root@<host> ~/sentinel-hosts/<host>   # sekaligus kirim sentinel.env + known_keys.txt milik host itu
```
Simpan folder konfigurasi per host **di luar repo** (berisi rahasia). Templat lengkap: `deploy/example/sentinel.env.example`.

Di host:
```sh
sentinel init -audit-rules     # deteksi host, tulis sentinel.env (600), buat key bouncer CrowdSec, pasang aturan auditd
nano /etc/sentinel-guard/sentinel.env   # isi TELEGRAM_* dan/atau SMTP_*, disarankan DEADMAN_URL
sentinel keys                  # daftar key SSH di authorized_keys host
sentinel keys trust <fingerprint>       # setujui key tim SETELAH dicek dengan pemiliknya
sentinel doctor                # periksa konfigurasi, sumber, izin baca, saluran
sentinel test-notify           # kirim pesan uji ke semua saluran
systemctl enable --now sentinel-guard
```

## Perintah
| Perintah | Guna |
|---|---|
| `sentinel init [-force] [-audit-rules] [-crowdsec=false]` | Membuat `sentinel.env` dan `known_keys.txt` dari hasil deteksi. Key SSH yang ditemukan ditulis sebagai komentar: key yang sudah ada di host bisa saja ditanam penyerang |
| `sentinel keys` / `sentinel keys trust <fp>...\|all` | Melihat dan menyetujui key SSH tim |
| `sentinel doctor` | Menampilkan profil, sumber, saluran, rute, dan masalah konfigurasi (alias: `check-config`) |
| `sentinel test-notify` | Uji Telegram, email, dead-man |
| `sentinel silence 30m [alasan]` / `off` / `status` | Mode senyap 1m–24h |
| `sentinel scan-once [-from-start] [-only a,b] [-summary]` | Satu putaran sumber tanpa mengirim atau menyimpan. `-from-start` membaca log dari awal (uji aturan pada log lama); `-summary` menghitung berapa pesan yang akan terkirim |
| `sentinel run` | Mode service |

Semua perintah menerima `-config <path>`; bawaan `/etc/sentinel-guard/sentinel.env`.

## Konfigurasi
Format `KEY=nilai`, satu per baris. Variabel environment proses menimpa file. Key yang salah ketik diperingatkan oleh `doctor`.

Cara termudah: ubah langsung di host, lalu muat ulang.
```sh
nano /etc/sentinel-guard/sentinel.env     # izin 600, hanya root
sentinel doctor && systemctl restart sentinel-guard
```
Contoh email Gmail (butuh app password, bukan password akun):
```sh
SMTP_HOST=smtp.gmail.com
SMTP_USERNAME=alert@contoh.com
SMTP_PASSWORD=abcdabcdabcdabcd       # 16 huruf app password, tanpa spasi
SMTP_TO=tim@contoh.com
```
Selama isian email belum lengkap, email dianggap belum aktif; agen tetap berjalan.

Opsional, bila `sentinel.env` dikelola dari luar host (mis. repo konfigurasi): rahasia bisa ditaruh di file terpisah dengan `NAMA_FILE=path` (mis. `SMTP_PASSWORD_FILE=smtp_password`, relatif ke folder `sentinel.env`). Berlaku untuk `SMTP_PASSWORD`, `TELEGRAM_BOT_TOKEN`, `DEADMAN_URL`, `WEBHOOK_TOKEN`, `CROWDSEC_API_KEY`. Daftar lengkap dengan penjelasan: `deploy/example/sentinel.env.example` (dibuat dari registri yang sama dengan kode).

Yang paling sering diubah:
| Variabel | Bawaan | Arti |
|---|---|---|
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | kosong | Telegram mati bila kosong |
| `SMTP_HOST`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_TO` | kosong | Pakai akun pengirim khusus alert |
| `DEADMAN_URL` | kosong | Ping HTTPS berkala (mis. healthchecks.io): bila agen mati, layanan itu yang memberi tahu |
| `SENTINEL_ROUTE_CRITICAL` / `_WARN` / `_INFO` | `all` / `all` / `digest` | `all`, `telegram`, `email`, `digest`, atau gabungan |
| `SENTINEL_RULES` | kosong | Ubah severity per aturan: `ssh.login.known=warn,web.scan=off` |
| `SENTINEL_DIGEST_AT`, `SENTINEL_TZ` | `07:00`, zona host | Jam ringkasan harian |
| `WEB_EXEC_ALLOW` | dari profil | Perintah yang wajar dijalankan user web, wildcard pada baris perintah: `node /app/worker.js*,sh -c *artisan schedule:run*` |
| `IOC_WEB_PATHS`, `IOC_FILE_STRINGS` | kosong | Penanda penyerang khusus host (dari insiden) |

### auditd
`sentinel init -audit-rules` memasang `/etc/audit/rules.d/60-sentinel-guard.rules` (hanya perubahan file penting dan eksekusi; tanpa syscall berat). Bila host sudah punya aturan sendiri dengan key yang sama, init tidak memasang aturan ganda. Severity per key: bawaan di kode, ditambah `AUDITD_CRITICAL_KEYS`, `AUDITD_WARN_KEYS`, `AUDITD_INFO_KEYS`, `AUDITD_IGNORE_KEYS` untuk key milik host. Perintah yang dijalankan user web (key `web_exec`) dinilai per perintah: shell, alat jaringan, dan interpreter di luar `WEB_EXEC_ALLOW` dari request web = critical.

### CrowdSec
Sentinel adalah bouncer **baca-saja**: menarik keputusan baru dari LAPI dan melaporkannya; tidak memblokir apa pun. `sentinel init` membuat key-nya (`cscli bouncers add sentinel-guard`). Manual:
```sh
cscli bouncers add sentinel-guard -o raw   # salin ke CROWDSEC_API_KEY
```
Keputusan dari blocklist komunitas (`CAPI`, `lists`) diabaikan secara bawaan (`CROWDSEC_IGNORE_ORIGINS`).

## Beban
Satu proses Go (`Nice=10`, `IOSchedulingClass=idle`, `CPUQuota=10%`, `MemoryMax=128M`). Log dibaca inkremental (hanya baris baru), file penting di-hash tiap menit, auditd dibaca dari file log (tanpa koneksi netlink).

## Prinsip
- Sensor selalu aktif, murah, deterministik. Isi log dan event adalah data tak tepercaya.
- Rahasia tidak pernah ditulis ke log, event, atau pesan (token, password, URL dengan kredensial disamarkan).
- Agen di host yang sudah dibobol bukan pengganti pemantauan dari luar: pasang `DEADMAN_URL`.

## Struktur
```
cmd/sentinel/        perintah (init, keys, doctor, test-notify, silence, scan-once, run)
internal/config/     registri variabel, profil, deteksi host
internal/collector/  ssh, persistence, process, listen, weblog, applog, audit, crowdsec, vault
internal/rules/      rute severity, penggabungan (cooldown + rollup), mode senyap
internal/setup/      pembuatan sentinel.env, known_keys, aturan auditd, bouncer CrowdSec
internal/notify/     pengosongan outbox ke saluran
internal/sink/       email (SMTP), Telegram, dead-man
internal/alert/      format pesan dan ringkasan
internal/spool/      SQLite: antrean webhook, outbox, ringkasan, cursor
schemas/             JSON Schema event v1 (kontrak webhook)
docs/DETECTIONS.md   katalog aturan
```

## Webhook (opsional)
`WEBHOOK_URL` (HTTPS) dan `WEBHOOK_TOKEN` mengirim semua event schema v1 sebagai `POST {"events":[...]}` dengan header Bearer. Penerima wajib menjawab `2xx` hanya setelah batch tersimpan, dan men-dedup berdasarkan host + ID event. `400/413/422` membuat Sentinel membagi batch untuk mengisolasi event yang ditolak; `401/403` = masalah token; `429/5xx` dicoba ulang. Antrean di `SENTINEL_STATE_DIR/spool.db` bertahan saat restart.

## Build
```sh
go build ./cmd/sentinel && ./sentinel version
go test ./...
```
