# sentinel-guard

Agen keamanan host Linux yang ringan. Satu binary Go + service systemd. Sentinel membaca sumber yang sudah ada di server (log SSH, log web, file penting, proses, auditd, CrowdSec), menilai dengan aturan deterministik (tanpa LLM), lalu **merangkum** dan mengirim alert ke **email** dan/atau **Telegram**. Webhook (mis. platform SOAR/AI) opsional.

Status: 0.2.0-dev. Berjalan di produksi pada Ubuntu 22.04.

## Pasang (3 langkah)
**1. Kirim dan pasang.** Dari laptop yang punya repo ini (butuh Go dan SSH root ke server):
```sh
scripts/deploy.sh root@<server>
```
Atau, bila binary `sentinel` (linux) sudah ada di server: `sudo ./sentinel install`.

`sentinel install` mengerjakan semuanya dan aman diulang (dipakai juga untuk upgrade):
- memasang program di `/opt/sentinel-guard/sentinel` (perintah `sentinel`) dan service systemd `sentinel-guard`;
- bila belum ada konfigurasi: mendeteksi stack server, menulis `/etc/sentinel-guard/sentinel.env`, mendaftar key SSH yang ada (belum disetujui), dan membuat key CrowdSec baca-saja bila CrowdSec terpasang;
- menulis panduan khusus server itu di **`/etc/sentinel-guard/PANDUAN.md`** (lokasi file, start/stop/restart, mode senyap, upgrade, copot);
- menyalakan service. Konfigurasi yang sudah ada tidak pernah ditimpa.

**2. Isi saluran.** Di server:
```sh
sentinel set SMTP_HOST=smtp.gmail.com SMTP_USERNAME=alert@contoh.com SMTP_TO=tim@contoh.com
sentinel set SMTP_PASSWORD          # app password Gmail; diminta tanpa ditampilkan
sentinel test-notify
```
Telegram: `sentinel set TELEGRAM_BOT_TOKEN` lalu `sentinel set TELEGRAM_CHAT_ID=-100...`. `sentinel set` memeriksa nilai sebelum menyimpan (salinan lama `.bak`) dan me-restart service.

**3. Setujui key SSH tim.**
```sh
sentinel keys                        # daftar key di authorized_keys: dikenal / BELUM
sentinel keys trust <fingerprint>    # setelah dicek dengan pemiliknya
```
Key yang sudah ada di server sengaja tidak langsung dipercaya: bisa saja ditanam penyerang.

Selesai. Cek kapan saja dengan `sentinel doctor`. Copot: `sentinel uninstall` (konfigurasi tetap) atau `sentinel uninstall -purge` (semua).

## Cara kerja
```
 1. SUMBER                      2. ATURAN               3. RUTE                    4. SALURAN
 (menyala otomatis bila ada)    (deterministik)
 ssh: login, key asing          critical  ───────────>  segera                ──>  email
 file penting: hash, isi        warn      ───────────>  digabung tiap 2 menit ──>  Telegram
 proses user web, /tmp          info      ───────────>  ringkasan harian 07:00     webhook (opsional)
 port listen baru                                                                   dead-man ping
 log web & aplikasi             + penggabungan: kejadian serupa dalam 15 menit dikirim sekali,
 auditd, CrowdSec, Vault          sisanya dilaporkan "Masih berlangsung (+N)"
```
1. **Sumber** dibaca inkremental (hanya baris/perubahan baru). Profil stack (`linux, nginx, apache, php, laravel, node, python, java, docker`) dan sumber yang tersedia dikenali otomatis; ubah dengan `SENTINEL_PROFILES` / `SENTINEL_SOURCES` (`auto,-nama`).
2. **Aturan** memberi severity per temuan (katalog: `docs/DETECTIONS.md`). Ubah per aturan dengan `SENTINEL_RULES=aturan=info|warn|critical|off`.
3. **Rute** menentukan ke mana tiap severity pergi (`SENTINEL_ROUTE_*`). Pesan yang gagal dikirim disimpan di antrean (SQLite) dan dicoba ulang, juga setelah restart.
4. **Mode senyap** (`sentinel silence 30m deploy`): saat deploy/maintenance hanya critical yang dikirim, sisanya masuk ringkasan.

Isi alert dikutip apa adanya dari log. Bagian seperti URL, perintah, atau user agent bisa dibuat penyerang, karena itu pesan ditutup dengan pengingat untuk memeriksa langsung di server.

## Perintah
| Perintah | Guna |
|---|---|
| `sentinel install [-audit-rules] [-no-start]` | Pasang/upgrade program, service, konfigurasi (bila belum ada), PANDUAN.md. `-audit-rules`: pasang aturan auditd generik bila host belum punya |
| `sentinel uninstall [-purge]` | Copot service dan program; `-purge` juga konfigurasi, data, aturan auditd, bouncer CrowdSec |
| `sentinel set KEY=nilai...` / `sentinel set KEY` | Ubah konfigurasi; `KEY` saja = rahasia, diminta tanpa ditampilkan |
| `sentinel keys` / `sentinel keys trust <fp>...\|all` | Melihat dan menyetujui key SSH tim |
| `sentinel doctor` | Profil, sumber, saluran, rute, dan masalah konfigurasi (alias: `check-config`) |
| `sentinel test-notify` | Uji email, Telegram, dead-man |
| `sentinel silence 30m [alasan]` / `off` / `status` | Mode senyap 1m–24h |
| `sentinel scan-once [-from-start] [-only a,b] [-summary]` | Satu putaran sumber tanpa mengirim atau menyimpan. `-from-start` membaca log dari awal (uji aturan pada log lama); `-summary` menghitung berapa pesan yang akan terkirim |
| `sentinel init [-force]` | Hanya membuat konfigurasi (dipakai oleh `install`) |
| `sentinel run` | Mode service (dipakai systemd) |

Semua perintah menerima `-config <path>`; bawaan `/etc/sentinel-guard/sentinel.env`.

## Konfigurasi
Format `KEY=nilai`, satu per baris; setiap variabel dijelaskan di file itu sendiri. Variabel environment proses menimpa file. Key yang salah ketik diperingatkan oleh `doctor`.

Selain `sentinel set`, file boleh diedit langsung:
```sh
nano /etc/sentinel-guard/sentinel.env     # izin 600, hanya root
sentinel doctor && systemctl restart sentinel-guard
```
Contoh email Gmail (butuh app password, bukan password akun):
```sh
SMTP_HOST=smtp.gmail.com
SMTP_USERNAME=alert@contoh.com
SMTP_PASSWORD=abcdabcdabcdabcd       # app password 16 huruf
SMTP_TO=tim@contoh.com
```
Selama isian email belum lengkap, email dianggap belum aktif; agen tetap berjalan.

Opsional, bila `sentinel.env` dikelola dari luar host (mis. repo konfigurasi): rahasia bisa ditaruh di file terpisah dengan `NAMA_FILE=path` (mis. `SMTP_PASSWORD_FILE=smtp_password`, relatif ke folder `sentinel.env`). Berlaku untuk `SMTP_PASSWORD`, `TELEGRAM_BOT_TOKEN`, `DEADMAN_URL`, `WEBHOOK_TOKEN`, `CROWDSEC_API_KEY`. Daftar lengkap dengan penjelasan: `deploy/example/sentinel.env.example` (dibuat dari registri yang sama dengan kode).

Yang paling sering diubah:
| Variabel | Bawaan | Arti |
|---|---|---|
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | kosong | Telegram mati bila kosong |
| `SMTP_HOST`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_TO` | kosong | Pakai akun pengirim khusus alert |
| `DEADMAN_URL` | kosong | Ping HTTPS berkala (mis. healthchecks.io): bila agen mati, layanan itu yang memberi tahu. Isi dengan `sentinel set DEADMAN_URL` |
| `SENTINEL_ROUTE_CRITICAL` / `_WARN` / `_INFO` | `all` / `all` / `digest` | `all`, `telegram`, `email`, `digest`, atau gabungan |
| `SENTINEL_RULES` | kosong | Ubah severity per aturan: `ssh.login.known=warn,web.scan=off` |
| `SENTINEL_DIGEST_AT`, `SENTINEL_TZ` | `07:00`, zona host | Jam ringkasan harian |
| `WEB_EXEC_ALLOW` | dari profil | Perintah yang wajar dijalankan user web, wildcard pada baris perintah: `node /app/worker.js*,sh -c *artisan schedule:run*` |
| `IOC_WEB_PATHS`, `IOC_FILE_STRINGS` | kosong | Penanda penyerang khusus host (dari insiden) |

### auditd
`sentinel install -audit-rules` memasang `/etc/audit/rules.d/60-sentinel-guard.rules` (hanya perubahan file penting dan eksekusi; tanpa syscall berat). Bila host sudah punya aturan sendiri dengan key yang sama, init tidak memasang aturan ganda. Severity per key: bawaan di kode, ditambah `AUDITD_CRITICAL_KEYS`, `AUDITD_WARN_KEYS`, `AUDITD_INFO_KEYS`, `AUDITD_IGNORE_KEYS` untuk key milik host. Perintah yang dijalankan user web (key `web_exec`) dinilai per perintah: shell, alat jaringan, dan interpreter di luar `WEB_EXEC_ALLOW` dari request web = critical.

### CrowdSec
Sentinel adalah bouncer **baca-saja**: menarik keputusan baru dari LAPI dan melaporkannya; tidak memblokir apa pun. `sentinel install` membuat key-nya otomatis bila CrowdSec sudah terpasang. Manual:
```sh
cscli bouncers add sentinel-guard -o raw   # lalu: sentinel set CROWDSEC_API_KEY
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
cmd/sentinel/        perintah (install, set, keys, doctor, test-notify, silence, scan-once, run)
internal/config/     registri variabel, profil, deteksi host
internal/collector/  ssh, persistence, process, listen, weblog, applog, audit, crowdsec, vault
internal/rules/      rute severity, penggabungan (cooldown + rollup), mode senyap
internal/setup/      sentinel.env, known_keys, PANDUAN.md, aturan auditd, bouncer CrowdSec
packaging/           unit systemd (ikut di dalam binary)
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
