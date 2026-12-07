# sentinel-guard

Agen keamanan host ringan untuk Linux. Berjalan sebagai satu binary Go + service systemd, mendeteksi anomali dengan aturan deterministik (tanpa LLM), lalu mengirim event ke satu atau lebih penerima. **Standalone**: berguna sebagai monitor tanpa penerima. Penerima webhook (mis. platform SOAR/AI) opsional untuk investigasi dan respons.

Status (0.1.0-dev, 2026-12-07): heartbeat dan webhook (opsional) tersedia; collector **ssh, persistence, process, listen, weblog (nginx), applog (Laravel), vault**; notifikasi **email (SMTP)** dan **Telegram**, digest harian, dan **dead-man ping**. Katalog aturan: `docs/DETECTIONS.md`. Belum diuji di host Linux sungguhan (hanya unit test + build linux). Sensor CPU/memori masih direncanakan di `docs/PLAN.md`.

## Mulai cepat
Contoh konfigurasi ada di `deploy/example/`. Salin ke folder **di luar repo** (satu folder per host), lalu sesuaikan:

| File | Isi | Di-commit |
|---|---|---|
| `sentinel.toml` | collector, ambang, rule override |
| `known_keys.txt` | fingerprint key SSH tim yang sah |
| `sentinel.env` | kredensial SMTP/Telegram/dead-man (salin dari `sentinel.env.example`) |

Konfigurasi host nyata (nama host, alamat, key tim, kredensial) jangan di-commit ke repo ini.

```sh
cp -r deploy/example ~/sentinel-hosts/web-01
cp ~/sentinel-hosts/web-01/sentinel.env.example ~/sentinel-hosts/web-01/sentinel.env   # isi SMTP_*, TELEGRAM_*, DEADMAN_URL
scripts/deploy.sh ~/sentinel-hosts/web-01 root@<host> --dry-run   # lihat rencana
scripts/deploy.sh ~/sentinel-hosts/web-01 root@<host>             # build linux + kirim + pasang service
```

Di server:
```sh
/opt/sentinel-guard/sentinel check-config -config /etc/sentinel-guard/sentinel.toml
/opt/sentinel-guard/sentinel test-notify  -config /etc/sentinel-guard/sentinel.toml   # email/Telegram/dead-man uji
/opt/sentinel-guard/sentinel scan-once    -config /etc/sentinel-guard/sentinel.toml -from-start -only ssh,applog
journalctl -u sentinel-guard -f
```
`scan-once` menjalankan collector satu kali dan mencetak temuan sebagai JSON tanpa mengirim atau menyimpan state; `-from-start` membaca log dari awal (berguna untuk menguji aturan pada log insiden).

Beban: satu proses Go (`Nice=10`, `IOSchedulingClass=idle`, `CPUQuota=10%`, `MemoryMax=128M`). Log dibaca inkremental (hanya baris baru), file sensitif di-hash tiap menit.

## Prinsip
- Sensor selalu aktif, murah, deterministik. Otak (LLM) hanya dibangunkan saat ada insiden.
- Satu binary, tanpa runtime tambahan.
- Event dan log adalah data tak tepercaya.
- Sederhana dulu: rule + level (info/warn/critical). Tanpa eBPF, ML, UI.

## Struktur
```
cmd/sentinel/      entrypoint (run, check-config, scan-once, test-notify)
internal/collector/ ssh, persistence, process, listen, weblog, applog, vault
internal/rules/    severity override, cooldown, digest
internal/notify/   pengosongan outbox ke sink
internal/sink/     email (SMTP), Telegram, dead-man
internal/alert/    format pesan
internal/spool/    SQLite: antrean webhook, outbox, digest, cursor
internal/event/    tipe event v1
packaging/systemd/ unit service
deploy/example/    contoh konfigurasi host (host nyata disimpan di luar repo)
scripts/           deploy.sh (lokal), install.sh (di host)
docs/DETECTIONS.md katalog aturan
schemas/           JSON Schema event v1
docs/PLAN.md       rencana produk dan tahapan
docs/DEVELOPMENT.md  tugas, kebutuhan development, strategi uji
```

## Konfigurasi notifikasi (`sentinel.env`)
| Variabel | Arti |
|---|---|
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_TLS` (`starttls`/`tls`/`none`) | Server SMTP. Kosongkan `SMTP_HOST` untuk mematikan email |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | Kredensial (wajib TLS kecuali relay localhost) |
| `SMTP_FROM`, `SMTP_TO` | Pengirim dan penerima (dipisah koma) |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | Opsional |
| `DEADMAN_URL` | Opsional, HTTPS (mis. healthchecks.io). Disarankan |

`env_file` di TOML menunjuk file ini (relatif terhadap TOML). Nilainya tidak pernah ditulis ke log, event, atau pesan error.

## Build
```
go build ./cmd/sentinel
./sentinel version
```

## Validasi konfigurasi

Simpan TOML berikut sebagai `sentinel.toml`. Gunakan URL penerima HTTPS dan simpan token di file `ingest.token` yang hanya dapat dibaca oleh akun service.

```toml
state_dir = "/var/lib/sentinel-guard"
heartbeat_every = "30s"

[spool]
max_bytes = 268435456
max_age = "72h"

[webhook]
url = "https://receiver.example.test/api/security/v1/events"
token_file = "ingest.token"
timeout = "10s"
```

```sh
./sentinel check-config -config ./sentinel.toml
```

Path token relatif dihitung dari lokasi file TOML. Jika `-config` tidak diberikan, Sentinel membaca `/etc/sentinel-guard/sentinel.toml`. Perintah memeriksa konfigurasi dan file token tanpa menghubungi penerima.

## Menjalankan heartbeat

```sh
./sentinel run -config ./sentinel.toml
```

Sentinel mengirim `POST` HTTPS dengan header Bearer dan body `{"events":[...]}`. Penerima wajib mengembalikan `2xx` hanya setelah menerima batch secara persisten dan menduplikasi berdasarkan identitas host serta ID event. Jika penerima menolak batch dengan `400`, `413`, atau `422`, Sentinel membagi batch untuk mengisolasi event yang ditolak. Gunakan `401` atau `403` untuk masalah token dan `429` atau `5xx` untuk kegagalan yang perlu dicoba ulang.

Antrean berada di `state_dir/spool.db` dan bertahan saat agen restart. Batas `spool.max_bytes` menghitung payload aktif. File SQLite, indeks, dan WAL membutuhkan ruang tambahan. Heartbeat melaporkan umur antrean dan jumlah kumulatif event yang hilang karena retensi, kuota, atau penolakan permanen. Pengujian ujung-ke-ujung saat ini memakai penerima HTTPS tiruan di test Go.
