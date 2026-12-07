# sentinel-guard: rencana produk

Revisi 2026-12-07. Tahap 1 selesai di kode; sebagian tahap 2–3 dipercepat pasca-insiden nyata (collector ssh/persistence/process/listen/weblog/applog/vault, sink email/Telegram, dead-man). Belum diuji di host Linux sungguhan; semua angka adalah target awal.

## 1. Tujuan
Agen host Linux yang ringan, deterministik, dan bisa berdiri sendiri sebagai monitor keamanan. Penerima webhook (mis. platform SOAR/AI untuk investigasi dan respons) bersifat opsional. Tanpa penerima, produk tetap mengirim alert ke webhook/email/Telegram.

## 2. Keputusan
- **Go**, satu binary statis (`linux/amd64`, `linux/arm64`), service systemd.
- Repo ini independen. Kontrak dengan penerima adalah `schemas/event.v1.json`.
- Sederhana dulu: rule + level (info/warn/critical). Tanpa eBPF, ML, UI, multi-tenant.
- Event dan isi log adalah data tak tepercaya.

## 3. Arsitektur
```
Host Linux
  sentinel (systemd)
   |- collectors: heartbeat, CPU/RAM/disk (/proc), SSH (journald),
   |              sudo/user baru, proses baru (snapshot), persistence (hash)
   |- rules: threshold, allowlist, dedup, cooldown, rate-limit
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
| 3 | Sink email/Telegram, mode observe | Alert sampai tanpa penerima |
| 4 | Self-protection, network collector, audit lokal, pause flag | Mematikan agen memicu event, koneksi keluar baru terdeteksi, flag pause terlihat di heartbeat |
| 5 | Rilis bertanda tangan, upgrade/rollback, rollout host | Tiap host punya identitas sendiri |

Target (belum diuji): idle <1% CPU, RSS <50 MiB, event tiba <10 detik pada link sehat.

## 7. Belum diputuskan
Versi Ubuntu/distro tiap server, server pilot, lisensi, nama modul Go final. Penyimpanan spool: SQLite (driver murni-Go, diputuskan).
