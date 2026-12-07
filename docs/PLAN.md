# sentinel-guard: rencana produk

Revisi 2026-12-07 (0.2.0-dev). Tahap 1–3 selesai di kode: konfigurasi satu file env dengan deteksi otomatis, sumber ssh/persistence/process/listen/weblog/applog/auditd/crowdsec/vault, saluran Telegram/email/dead-man/webhook, rute per severity, penggabungan alert, ringkasan harian, mode senyap. Diuji dengan `scan-once` pada log insiden di host Ubuntu 22.04; belum berjalan sebagai service di host produksi. Angka beban adalah target.

## 1. Tujuan
Agen host Linux yang ringan, deterministik, dan bisa berdiri sendiri sebagai monitor keamanan. Penerima webhook (mis. platform SOAR/AI untuk investigasi dan respons) bersifat opsional. Tanpa penerima, produk tetap merangkum dan mengirim alert ke Telegram/email.

## 2. Keputusan
- **Go**, satu binary statis (`linux/amd64`, `linux/arm64`), service systemd.
- Repo ini independen. Kontrak dengan penerima adalah `schemas/event.v1.json`.
- Sederhana dulu: rule + level (info/warn/critical). Tanpa eBPF, ML, UI, multi-tenant.
- Event dan isi log adalah data tak tepercaya.

## 3. Arsitektur
```
Host Linux
  sentinel (systemd)
   |- sumber: ssh (auth.log), persistence (hash), proses (snapshot), port listen,
   |          log web, log aplikasi, auditd (audit.log), CrowdSec (LAPI, baca-saja), vault
   |- rules: severity, allowlist, rute per severity, cooldown + rollup, mode senyap
   |- spool: antrean di disk, hapus setelah ACK
   |- sinks: webhook generik (penerima apa pun yang memenuhi kontrak event v1), email, Telegram
   '- guard: self-protection, audit lokal, pause flag
```
Arah komunikasi (diputuskan): **Sentinel hanya mengirim (POST) event berupa alert ke penerima. penerima lalu masuk lewat SSH (skill SSH) ke host asal sinyal untuk memeriksa dan bertindak.** Sentinel tidak menarik job, tidak membuka port baru, dan tidak punya executor aksi.
Server yang sudah punya Prometheus: Alertmanager dapat mengirim webhook ke penerima yang sama (adapter di sisi penerima). Collector CPU Sentinel dimatikan di host itu.

## 4. Pengiriman
- `POST` JSON batch, `Authorization: Bearer <token-host>`, HTTPS. Identitas host ditentukan penerima dari token.
- Dedup `(host_id, event_id)`. Retry dengan backoff + jitter. `401/403` = masalah kredensial. Payload ditolak permanen dicatat terpisah.
- Link putus: deteksi lokal tetap jalan. Default spool 256 MiB atau 72 jam, anomali diprioritaskan di atas heartbeat, jumlah data hilang dilaporkan saat pulih.
- Heartbeat tiap 30 detik membawa versi agen, status collector, umur antrean tertua.

## 5. Respons: dilakukan penerima lewat SSH
Event adalah **pesan alert**: fakta (host, aturan yang terpicu, bukti, waktu), bukan perintah. penerima membuka percakapan, lalu memakai skill SSH ke host asal sinyal. Alamat SSH diambil dari registri host di penerima berdasarkan identitas token, bukan dari isi event.

Agen **tidak punya kode aksi** (tidak ada `sentinel act`, tidak ada executor). Akses SSH, user, key, dan sudoers dikelola di sisi penerima (lihat dokumentasi penerima).

Yang tetap dikerjakan agen untuk mendukung respons:
- **Self-protection**: deteksi upaya mematikan agen atau mengubah binary/config/spool, kirim event sebelum mati.
- **Audit lokal**: catat perubahan konfigurasi agen dan kirim keluar host.
- **Pause flag**: file lokal yang membuat agen menandai alert sebagai `paused` agar penerima tidak bertindak otomatis (penerima wajib memeriksa flag ini dari heartbeat).

Pengetatan opsional (backlog, bukan MVP): subcommand `sentinel act` dengan allowlist aksi dan `command=` di `authorized_keys`, bila nanti ingin membatasi kunci penerima.

## 6. Tahapan
| Tahap | Isi | Selesai bila |
|---|---|---|
| 0 | Kerangka repo, schema v1 | `go build` lulus (ini) |
| 1 | Config, spool, sink webhook, heartbeat, unit systemd | Event tiba di penerima, dedup, retry, pulih setelah restart |
| 2 | Collector CPU/RAM/disk, SSH, persistence, proses baru | Uji beban terkontrol di 1 host pilot, false positive terukur |
| 3 | Sink email/Telegram, rute, rollup, ringkasan, mode senyap, auditd, CrowdSec, `init`/`doctor`/`keys` | Alert sampai tanpa penerima; satu hari log insiden menjadi ±165 pesan |
| 4 | Self-protection, network collector, audit lokal, pause flag | Mematikan agen memicu event, koneksi keluar baru terdeteksi, flag pause terlihat di heartbeat |
| 5 | Rilis bertanda tangan, upgrade/rollback, rollout host | Tiap host punya identitas sendiri |

Target (belum diuji): idle <1% CPU, RSS <50 MiB, event tiba <10 detik pada link sehat.

## 7. Belum diputuskan
Lisensi. Sumber journald (host tanpa rsyslog). Collector CPU/RAM/disk. Penyimpanan spool: SQLite (driver murni-Go, diputuskan).
