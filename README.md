# Sentinel Guard

Sentinel Guard adalah agen keamanan ringan untuk server Linux. Ia mengawasi tanda-tanda server dibobol (login SSH asing, file penting berubah, webshell, proses mencurigakan, dan lainnya), merangkumnya, lalu mengirim alert ke **email** dan/atau **Telegram**.

## Kelebihan

- **Pasang sekali jalan.** Satu perintah memasang program, service, dan konfigurasi. Stack server (nginx, PHP/Laravel, Node, Docker, dll.), user web, key SSH tim, auditd, dan CrowdSec dikenali otomatis.
- **Tidak berisik.** Kejadian serupa digabung, warn dikumpulkan menjadi satu pesan, info cukup di ringkasan harian. Satu hari serangan dengan ribuan request menjadi puluhan pesan, bukan ribuan.
- **Dibangun dari insiden nyata.** Aturannya mengenali pola yang benar-benar dipakai penyerang: webshell, key SSH tertanam, naik ke root lewat localhost, persistensi di cron/systemd, pengunduhan data massal.
- **Data tetap di server.** Tanpa layanan cloud, tanpa AI, tanpa port terbuka. Penilaian deterministik: aturan yang sama selalu memberi hasil yang sama.
- **Ringan.** Satu program tanpa dependensi. CPU dibatasi 10%, RAM maksimal 128 MB, prioritas rendah. Log dibaca hanya bagian yang baru.
- **Tidak kehilangan alert.** Pesan yang gagal terkirim disimpan dan dicoba ulang, juga setelah server restart. Rahasia (token, password) disamarkan dari isi pesan.
- **Melengkapi, bukan mengganti.** Membaca auditd dan CrowdSec yang sudah ada tanpa mengubah aturan atau memblokir apa pun.

## Cara kerja

```
  1. SUMBER                    2. PENILAIAN          3. PENGIRIMAN                 4. SALURAN
  login SSH & key              critical  ────────>  segera                 ────>  email
  file penting (hash, isi)     warn      ────────>  digabung tiap 2 menit  ────>  Telegram
  proses user web, /tmp        info      ────────>  ringkasan harian 07:00
  port baru
  log web & aplikasi           Kejadian serupa dalam 15 menit dikirim sekali;
  auditd, CrowdSec, Vault      sisanya dilaporkan sebagai "Masih berlangsung (+N)".
                               (Angka di atas untuk mode bawaan, medium. Lihat "Mode".)
```

1. **Sumber.** Sentinel membaca log dan file yang sudah ada di server, hanya bagian yang baru. Sumber yang tersedia (nginx/apache, PHP/Laravel, Node, Docker, auditd, CrowdSec, dll.) dikenali otomatis saat instalasi.
2. **Penilaian.** Setiap temuan diberi tingkat: **critical** (kemungkinan dibobol, perlu dicek sekarang), **warn** (mencurigakan), atau **info** (catatan). Daftar lengkap aturan ada di [docs/DETECTIONS.md](docs/DETECTIONS.md).
3. **Pengiriman.** Critical dikirim segera. Warn dikumpulkan sebentar agar beberapa temuan menjadi satu pesan. Info hanya masuk ringkasan harian. Pesan yang gagal terkirim disimpan dan dicoba ulang, juga setelah server restart.
4. **Saluran.** Email (SMTP, mis. Gmail) dan/atau Telegram.

## Instalasi

Yang dibutuhkan:
- Server Linux dengan systemd (Ubuntu, Debian, RHEL, dan sejenisnya) dan akses root.
- Git dan [Go 1.23+](https://go.dev/dl/) di komputer yang dipakai untuk build.

### Cara A: dari komputer Anda (disarankan)
Server tidak perlu Go. Program di-build di komputer Anda lalu dikirim lewat SSH.
```sh
git clone https://github.com/andrastuff/sentinel-guard.git
cd sentinel-guard
scripts/deploy.sh root@<alamat-server>
```

### Cara B: langsung di server
```sh
git clone https://github.com/andrastuff/sentinel-guard.git
cd sentinel-guard
go build -o sentinel ./cmd/sentinel
sudo ./sentinel install
```

Kedua cara menjalankan `sentinel install`, yang:
- memasang program `sentinel` dan service `sentinel-guard`, lalu menyalakannya;
- membuat konfigurasi `/etc/sentinel-guard/sentinel.env` dari hasil deteksi server (bila belum ada; konfigurasi yang sudah ada tidak pernah ditimpa);
- mendaftarkan semua key SSH yang ada di server sebagai key tim;
- membuat key CrowdSec baca-saja bila CrowdSec terpasang;
- menulis panduan ini ke `/etc/sentinel-guard/PANDUAN.md`, ditambah status server tersebut.

Ingin Sentinel juga memasang aturan auditd? Tambahkan `-audit-rules` (lihat bagian auditd di bawah).

## Setelah instalasi

**1. Isi saluran notifikasi.** Contoh Gmail (pakai app password, bukan password akun):
```sh
sentinel set SMTP_HOST=smtp.gmail.com SMTP_USERNAME=alert@contoh.com SMTP_TO=tim@contoh.com
sentinel set SMTP_PASSWORD          # diminta tanpa ditampilkan
```
Telegram (token dari @BotFather, ID grup diawali `-100`):
```sh
sentinel set TELEGRAM_BOT_TOKEN
sentinel set TELEGRAM_CHAT_ID=-1001234567890
```

**2. Cek key SSH tim.** Semua key yang ada di server saat instalasi otomatis dianggap milik tim. Lihat daftarnya, lalu hapus yang tidak Anda kenali (key asing bisa saja sudah ditanam sebelum Sentinel dipasang):
```sh
sentinel keys                         # daftar key di server: dikenal / BELUM
sentinel keys remove <fingerprint>    # hapus key yang tidak dikenal dari daftar
sentinel keys add <fingerprint>       # tambah key anggota tim baru
```
Login, atau key baru di `authorized_keys`, yang tidak ada di daftar akan memicu alert critical.

**3. Uji.**
```sh
sentinel doctor        # konfigurasi, sumber, saluran
sentinel test-notify   # kirim pesan uji
```

**Disarankan: pemantau dari luar.** Penyerang yang menguasai root bisa mematikan Sentinel. Daftarkan URL ping di layanan seperti healthchecks.io, dan layanan itu yang memberi tahu bila ping berhenti:
```sh
sentinel set DEADMAN_URL
```

## Penggunaan sehari-hari

| Keperluan | Perintah |
|---|---|
| Status | `systemctl status sentinel-guard` |
| Log agen | `journalctl -u sentinel-guard -f` |
| Restart | `systemctl restart sentinel-guard` |
| Hentikan / nyalakan | `systemctl stop sentinel-guard` / `systemctl start sentinel-guard` |
| Mode senyap (mis. saat deploy): hanya critical yang dikirim | `sentinel silence 30m deploy` (1m sampai 24h) |
| Akhiri mode senyap | `sentinel silence off` |
| Periksa konfigurasi | `sentinel doctor` |
| Kirim pesan uji | `sentinel test-notify` |
| Lihat panduan di server | `cat /etc/sentinel-guard/PANDUAN.md` |

## Membaca alert

```
🔴 CRITICAL · web-01 · 2026-12-08 00:02:11 WIB
Login SSH root dengan key yang tidak dikenal dari 203.0.113.7
    aturan: ssh.login.unknown_key
    ...
```
- 🔴 **critical**: periksa sekarang. 🟠 **warn**: periksa hari ini. 🔵 **info**: hanya di ringkasan harian.
- **"Masih berlangsung (+N)"**: kejadian yang sama terus terjadi; jumlah, rentang waktu, dan IP teratas dirangkum dalam satu pesan.
- **Ringkasan harian** (bawaan 07:00) berisi semua kejadian 24 jam terakhir.
- Detail alert dikutip apa adanya dari log. URL, perintah, atau nama di dalamnya bisa dibuat penyerang, jadi jangan membuka tautan atau menjalankan perintah dari isi pesan; periksa langsung di server.

## Konfigurasi

Semua pengaturan ada di satu file, `/etc/sentinel-guard/sentinel.env`, dan setiap variabel dijelaskan di file itu. Cara mengubahnya:
```sh
sentinel set NAMA=nilai             # diperiksa dulu, salinan lama disimpan (.bak), service di-restart
```
atau edit langsung dengan `nano /etc/sentinel-guard/sentinel.env`, lalu `sentinel doctor && systemctl restart sentinel-guard`.

### Mode
Mode mengatur seberapa sering Sentinel mengirim pesan. Bawaan: **medium**. Ganti dengan `sentinel set SENTINEL_MODE=low` (atau `medium`, `high`).

| Mode | Critical | Warn | Info | Kejadian berulang dilaporkan | Cocok untuk |
|---|---|---|---|---|---|
| `low` | segera | ringkasan harian | ringkasan harian | tiap 60 menit | server ramai atau tim kecil yang hanya ingin diganggu untuk hal genting |
| `medium` | segera | digabung tiap 2 menit | ringkasan harian | tiap 15 menit | sebagian besar server |
| `high` | segera | segera (30 detik) | ringkasan harian | tiap 5 menit, dan setiap login SSH tim dikirim | server sensitif, atau beberapa minggu setelah insiden |

Pengaturan yang diisi sendiri (rute, jeda, aturan di bawah) selalu menang atas mode.

### Pengaturan lain
| Variabel | Bawaan | Guna |
|---|---|---|
| `SENTINEL_ROUTE_CRITICAL` / `_WARN` / `_INFO` | ikut mode | Ke mana tiap tingkat dikirim: `all`, `email`, `telegram`, `digest` |
| `SENTINEL_DIGEST_AT` | `07:00` | Jam ringkasan harian, atau `off` |
| `SENTINEL_RULES` | kosong | Ubah tingkat per aturan, mis. `ssh.login.known=warn,web.scan=off` |
| `WEB_EXEC_ALLOW` | sesuai stack | Perintah yang wajar dijalankan user web, mis. `node /app/worker.js*` |
| `WEBLOG_IGNORE_IPS` | kosong | IP yang diabaikan, mis. monitor uptime |
| `IOC_WEB_PATHS` | kosong | Path penanda penyerang yang diketahui, mis. `*/a1b2c3d4.php` |

## Integrasi

### auditd
auditd mencatat perubahan file dan eksekusi program langsung dari kernel, sehingga proses yang sangat singkat pun terlihat. Bila auditd terpasang, Sentinel membaca lognya otomatis.
- Belum punya aturan audit? `sudo sentinel install -audit-rules` memasang aturan yang ringan: perubahan file penting dan eksekusi, tanpa syscall berat.
- Sudah punya aturan sendiri? Sentinel tidak memasang aturan ganda. Petakan key milik Anda: `sentinel set AUDITD_WARN_KEYS=key_saya`.

### CrowdSec
Bila CrowdSec terpasang, Sentinel melaporkan IP yang baru diblokir CrowdSec. Sentinel hanya membaca dan tidak memblokir apa pun. Blokir massal dari daftar komunitas tidak dilaporkan agar tidak berisik.

Sentinel butuh key "bouncer" CrowdSec (`CROWDSEC_API_KEY`). Key ini dibuat dan diisi otomatis oleh `sentinel install` bila CrowdSec sudah terpasang saat itu. Bila CrowdSec baru dipasang setelah Sentinel:
```sh
sudo cscli bouncers add sentinel-guard -o raw    # menampilkan key baru
sentinel set CROWDSEC_API_KEY                    # tempel key tadi
```

### Webhook (opsional)
Untuk meneruskan semua kejadian ke sistem lain (SIEM, SOAR): `sentinel set WEBHOOK_URL=https://...` dan `sentinel set WEBHOOK_TOKEN`. Format data: `schemas/event.v1.json`.

## Upgrade dan copot

Upgrade: ambil versi terbaru, lalu pasang ulang. Konfigurasi tidak disentuh.
```sh
git pull
scripts/deploy.sh root@<alamat-server>
```
(Cara B: di server jalankan `git pull`, `go build -o sentinel ./cmd/sentinel`, lalu `sudo ./sentinel install`.)

Copot:
```sh
sudo sentinel uninstall          # hapus service dan program; konfigurasi tetap
sudo sentinel uninstall -purge   # hapus semuanya, termasuk konfigurasi dan data
```

## Lokasi file

| Apa | Di mana |
|---|---|
| Konfigurasi | `/etc/sentinel-guard/sentinel.env` |
| Key SSH tim yang sah | `/etc/sentinel-guard/known_keys.txt` |
| Panduan di server | `/etc/sentinel-guard/PANDUAN.md` |
| Program | `/opt/sentinel-guard/sentinel` (perintah `sentinel`) |
| Antrean dan state | `/var/lib/sentinel-guard` |
| Service | `sentinel-guard` |

Daftar lengkap aturan deteksi: `docs/DETECTIONS.md`.
