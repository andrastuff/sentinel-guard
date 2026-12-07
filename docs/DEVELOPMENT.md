# sentinel-guard: rencana pengembangan

Revisi 2026-12-07 (status pengerjaan di bawah). Melengkapi `docs/PLAN.md` (arah produk). Dokumen ini berisi tugas, kebutuhan development, strategi uji, dan syarat selesai. Semua angka adalah target awal yang belum diuji.

## 0. Status 2026-12-07
Dipercepat pasca-insiden nyata (lihat `docs/DETECTIONS.md`):
- Selesai di kode + unit test: T2.1 (sebagian: override, cooldown/dedup, digest), T2.3 (dari `auth.log`, bukan journald), T2.4, T2.5, T3.1, T3.3 (dead-man eksternal), T4.2 (sebagian: port listen baru). Tambahan di luar rencana: collector weblog (nginx), applog (Laravel), vault.
- Spool skema v2 (tabel `outbox`, `digest`; migrasi otomatis dari v1). Webhook kini opsional.
- Belum: uji sistem di VM/host Linux, T1.6 diuji nyata, T2.2, T2.6, T2.7, T3.2, T3.4, `-race` (butuh CGO di Windows; jalan di CI Linux).

## 1. Kebutuhan development

| Kebutuhan | Pilihan | Catatan |
|---|---|---|
| Bahasa | Go (versi stabil terbaru yang terpasang, tetapkan di `go.mod`) | Pengembangan di Windows, target Linux |
| Build | `GOOS=linux GOARCH=amd64/arm64 CGO_ENABLED=0`, `-buildvcs=false` bila bukan repo git | Tanpa CGO agar binary statis. Ini ikut menentukan pilihan SQLite (lihat T1.3) |
| Uji Linux | VM Ubuntu (Hyper-V/Multipass/WSL2 dengan systemd) atau satu server pilot non-produksi | journald, `/proc`, systemd tidak ada di Windows: uji integrasi wajib di Linux |
| Driver SQLite | `modernc.org/sqlite` (murni Go) | Diputuskan: SQLite. Murni-Go agar CGO tetap mati. Database di disk lokal, bukan filesystem jaringan. Ukur kecepatan dan RSS di pilot |
| Lint/format | `gofmt`, `go vet`, `staticcheck` atau `golangci-lint` | Gerbang CI |
| Uji | `go test ./... -race` | Unit test jalan di Windows dan Linux |
| CI | GitHub Actions (atau setara): build 2 arsitektur, vet, lint, test, hitung checksum | Belum ada remote, tentukan hosting repo |
| Beban uji | `stress-ng` (CPU/mem), script login SSH gagal | Hanya di VM/host uji |
| Penerima tiruan | server HTTP kecil (`cmd/fakesink`) untuk uji pengiriman | Dipakai sebelum penerima siap |
| Rilis | checksum SHA256 + tanda tangan (minisign atau cosign) | Tahap 5 |
| Dokumentasi | `docs/` di repo: PLAN, DEVELOPMENT, OPERATIONS, THREAT-MODEL | |

## 2. Struktur target
```
cmd/sentinel/        entrypoint agen (run, version, check-config)
cmd/fakesink/        penerima tiruan untuk uji
internal/config/     muat + validasi konfigurasi
internal/event/      tipe event v1
internal/collector/  heartbeat, resource, ssh, persistence, process
internal/rules/      threshold, allowlist, dedup, cooldown, rate-limit
internal/spool/      antrean disk
internal/sink/       webhook, email, telegram
internal/guard/      self-protection, audit lokal, pause flag (tahap 4)
packaging/systemd/   unit service
schemas/             JSON Schema
testdata/            contoh journal, /proc, event
docs/
```

## 3. Konvensi
- Satu tanggung jawab per paket. Collector hanya menghasilkan fakta, rules memutuskan, sink mengirim.
- Semua parameter dari luar (config, isi log, nama proses) divalidasi dan dibatasi ukurannya.
- Tidak ada kredensial, isi file, atau environment proses di event, log, maupun spool.
- Logging terstruktur (`log/slog`). Tidak menulis token ke log.
- Collector dan rule bisa diuji tanpa host nyata: baca dari antarmuka, bukan langsung dari `/proc`.
- Perubahan schema hanya lewat versi baru (`event.v2.json`), v1 tidak diubah setelah dirilis.
- Commit kecil, uji ditulis bersama kode (TDD untuk rules dan spool).

## 4. Tahap dan tugas

Format: ID, tugas, bukti selesai. Urutan mengikuti ketergantungan.

### Tahap 1: Fondasi agen
| ID | Tugas | Selesai bila |
|---|---|---|
| T1.1 | CI: build linux amd64/arm64, vet, lint, test -race | Pipeline hijau di commit kosong |
| T1.2 | `internal/config`: satu file env + registri variabel, deteksi profil, `sentinel doctor`, nilai default | Config salah ditolak dengan pesan jelas, uji tabel |
| T1.3 | `internal/spool` di **SQLite** (driver murni-Go `modernc.org/sqlite`, tanpa CGO, mode WAL): skema antrean + cursor collector dalam satu transaksi, ack, batas 256 MiB/72 jam, prioritas anomali, migrasi skema berversi | Uji pulih setelah kill di tengah tulis, disk penuh, batas usia, cursor dan event konsisten setelah crash. Build linux amd64/arm64 tetap statis |
| T1.4 | `internal/sink/webhook`: batch, bearer token, TLS, retry backoff+jitter, perilaku 401/403/429/5xx, payload ditolak permanen | Uji dengan `fakesink`: dedup, retry, ack hanya setelah 2xx |
| T1.5 | Collector heartbeat 30 detik (versi, status collector, umur antrean, jumlah hilang) | Terlihat di `fakesink` |
| T1.6 | Unit systemd dengan hardening (user khusus, `NoNewPrivileges`, `ProtectSystem`, `ReadWritePaths` terbatas) + skrip pasang | Pasang di VM, restart, reboot: service hidup |
| T1.7 | `cmd/fakesink` dan skenario uji end-to-end | `go test` e2e lulus |

Syarat selesai tahap: event tiba di penerima tiruan, input ganda tersimpan sekali, token salah ditolak, spool pulih setelah restart dan setelah jaringan putus.

### Tahap 2: Collector dan rules
| ID | Tugas | Selesai bila |
|---|---|---|
| T2.1 | `internal/rules`: threshold berdurasi, allowlist, dedup, cooldown, rate-limit, event pemulihan | Uji tabel untuk tiap aturan |
| T2.2 | Collector resource dari `/proc` (CPU, memori, disk) + proses teratas saat CPU tinggi | Beban `stress-ng` di VM memicu 1 event, bukan banjir |
| T2.3 | Collector SSH dari journald (login sukses/gagal, IP baru, akun sensitif), cursor tersimpan | Uji dengan sampel journal di `testdata/`, tidak ada event ganda setelah restart |
| T2.4 | Collector persistence: hash `authorized_keys`, crontab, unit systemd, user baru, sudoers | Ubah file di VM memicu critical |
| T2.5 | Collector proses baru: snapshot 5 detik, indikator `/tmp`, `/dev/shm`, nama tak dikenal. Catat batas proses singkat | Proses uji dari `/tmp` terdeteksi, false positive diukur |
| T2.6 | Sumber metrik alternatif: nonaktifkan collector resource bila host punya Prometheus | Konfigurasi per host |
| T2.7 | Ukur overhead (CPU, RSS) pada host pilot | Angka tercatat di `docs/BENCHMARK.md` |

### Tahap 3: Observe dan notifikasi
| ID | Tugas | Selesai bila |
|---|---|---|
| T3.1 | Sink email (SMTP) dan Telegram | Alert sampai tanpa penerima |
| T3.2 | Mode observe: hanya deteksi dan kirim, tanpa aksi | Flag di config, diuji |
| T3.3 | Pengawas ketersediaan penerima (dead-man switch): beri tahu bila penerima tidak sehat | Matikan penerima, notifikasi sampai |
| T3.4 | Observasi di host pilot 1–2 minggu, catat false positive, setel aturan | Laporan di `docs/PILOT-REPORT.md` |

### Tahap 4: Pendukung respons
Keputusan: Sentinel hanya mengirim event berupa alert; penerima masuk lewat SSH (skill SSH) ke host asal sinyal. Agen tidak punya executor atau kode aksi. Akses SSH dan daftar terlindungi dikelola di sisi penerima.

| ID | Tugas | Selesai bila |
|---|---|---|
| T4.1 | Self-protection: deteksi agen dihentikan, binary/config/spool diubah; kirim event sebelum mati (best effort) | `systemctl stop` dan perubahan config di VM menghasilkan event |
| T4.2 | Collector jaringan: koneksi keluar baru dan port listen baru dari `/proc/net` | Koneksi uji ke IP baru terdeteksi, false positive terukur |
| T4.3 | Audit lokal: perubahan config agen dan upaya akses ke spool dikirim keluar host | Audit tiba di penerima tiruan |
| T4.4 | Pause flag lokal (file); status dibawa heartbeat dan ditandai di alert | penerima dapat membaca status paused dari heartbeat |
| T4.5 | Format alert: fakta terstruktur (host, rule, bukti, waktu), tanpa kalimat perintah; field teks bebas dibatasi panjang dan ditandai data | Uji payload berisi teks instruksi tidak berubah menjadi field perintah |
| T4.6 | (Backlog, opsional) `sentinel act` dengan allowlist aksi dan `command=` di `authorized_keys` untuk membatasi kunci penerima | Diputuskan setelah pilot |

### Tahap 5: Rilis dan rollout
| ID | Tugas | Selesai bila |
|---|---|---|
| T5.1 | Rilis bertanda tangan + checksum, versi semver | Verifikasi tanda tangan terdokumentasi |
| T5.2 | Prosedur upgrade/rollback, `host_id`, config, spool bertahan | Uji upgrade lalu rollback di VM |
| T5.3 | Rotasi dan pencabutan token | Token lama ditutup setelah pengganti aktif |
| T5.4 | `OPERATIONS.md` dan `THREAT-MODEL.md` | Ditinjau |
| T5.5 | Rollout bertahap ke server lain | Tiap host punya identitas sendiri |

## 5. Strategi pengujian
1. **Unit**: rules, config, spool, parser journal (dari `testdata/`).
2. **Integrasi**: agen + `fakesink` (retry, dedup, pulih restart, jaringan putus).
3. **Sistem di VM Linux**: beban CPU, login SSH gagal, ubah `authorized_keys`, proses dari `/tmp`.
4. **Keamanan**: payload berukuran besar atau jahat di field log tidak merusak parser; token tidak muncul di log; agen tidak berjalan sebagai root bila tidak perlu.
5. **Kegagalan**: disk penuh, jam sistem melompat, reboot, penerima mati lama.
6. **Pilot** di host nyata non-produksi sebelum rollout.

## 6. Definition of Done (tiap tugas)
Kode + uji lulus (`-race`), `go vet`/lint bersih, dokumentasi diperbarui bila perilaku berubah, tidak ada kredensial di kode atau log, dan perilaku yang belum terbukti ditulis sebagai batasan.

## 7. Risiko
| Risiko | Mitigasi |
|---|---|
| Akses journald terlalu luas untuk akun agen | Ukur akses minimum di pilot, pakai grup `systemd-journal` bila cukup |
| Proses singkat lolos dari snapshot | Catat sebagai batas, auditd menyusul bila perlu |
| False positive memicu aksi salah | Observe dulu, daftar terlindungi, batas laju |
| Driver SQLite butuh CGO | Diputuskan memakai driver murni-Go `modernc.org/sqlite`. Verifikasi build lintas arsitektur dan kinerja di T1.3 |
| Penyerang root mematikan agen | Heartbeat dan log di luar host, pengawas silang |
| Lingkup melebar | Fitur di luar PLAN (eBPF, ML, UI) ditolak sampai tahap 5 selesai |

## 8. Keputusan yang masih terbuka
1. Hosting repo dan CI.
2. ~~Format config: YAML atau TOML~~ **Diputuskan: satu file env** (`sentinel.env`), dibuat oleh `sentinel init`. Rahasia boleh lewat `NAMA_FILE`.
3. ~~SQLite atau spool berkas~~ **Diputuskan: SQLite** (murni-Go, WAL).
4. Distro/versi Linux target dan server pilot.
5. Nama modul Go final dan lisensi.
6. Metode tanda tangan rilis (minisign atau cosign).

## 9. Hubungan dengan penerima
Penerima adalah konsumen kontrak `schemas/event.v1.json`. Pekerjaan sisi penerima (ingest, korelasi, investigasi, akses) di luar repo ini. Tahap 1–3 agen dapat dikembangkan tanpa penerima memakai `fakesink`.

## 10. Struktur kode, build, kontrak webhook

### Struktur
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

### Build dan uji
```sh
go build ./cmd/sentinel && ./sentinel version
go test ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o dist/sentinel ./cmd/sentinel
```
README.md ikut dibundel ke binary (`readme.go`) dan ditulis `sentinel install` sebagai PANDUAN.md di host: README adalah satu-satunya sumber panduan pengguna.

### Kontrak webhook
`WEBHOOK_URL` (HTTPS) dan `WEBHOOK_TOKEN` mengirim semua event schema v1 sebagai `POST {"events":[...]}` dengan header Bearer. Penerima wajib menjawab `2xx` hanya setelah batch tersimpan, dan men-dedup berdasarkan host + ID event. `400/413/422` membuat Sentinel membagi batch untuk mengisolasi event yang ditolak; `401/403` = masalah token; `429/5xx` dicoba ulang. Antrean di `SENTINEL_STATE_DIR/spool.db` bertahan saat restart.

