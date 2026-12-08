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
  login SSH & key              critical  ────────>  saat itu juga          ────>  email
  file penting (hash, isi)     realtime  ────────>  saat itu juga          ────>  Telegram
  proses user web, /tmp        warn      ────────>  digabung tiap 5 menit
  port baru                    info      ────────>  ringkasan harian 07:00
  log web & aplikasi
  auditd, CrowdSec, Vault      Kejadian yang sama dalam 30 menit dikirim sekali;
                               sisanya dirangkum: "Masih berlangsung (+N)".
                               (Angka untuk mode bawaan, medium. Lihat "Mode".)
```

1. **Sumber.** Sentinel membaca log dan file yang sudah ada di server, hanya bagian yang baru. Sumber yang tersedia (nginx/apache, PHP/Laravel, Node, Docker, auditd, CrowdSec, dll.) dikenali otomatis saat instalasi.
2. **Penilaian.** Setiap temuan diberi tingkat: **critical** (kemungkinan dibobol, perlu dicek sekarang), **warn** (mencurigakan), atau **info** (catatan). Beberapa aturan sensitif ditandai **realtime**, misalnya login SSH. Semua aturan dan tingkatnya ada di `rules.conf` (lihat [Aturan](#aturan-rulesconf)).
3. **Pengiriman.** Critical dan aturan realtime dikirim saat itu juga, di mode apa pun. Warn dikumpulkan lalu dikirim sebagai satu pesan per jendela waktu. Info hanya masuk ringkasan harian. Pesan yang gagal terkirim disimpan dan dicoba ulang, juga setelah server restart.
4. **Saluran.** Email (SMTP, mis. Gmail) dan/atau Telegram.

## Instalasi

Yang dibutuhkan:
- Server Linux dengan systemd (Ubuntu, Debian, RHEL, dan sejenisnya) dan akses root.
- Git dan [Go 1.23+](https://go.dev/dl/) di komputer yang dipakai untuk build.

### Mulai dari server kosong
Sentinel bisa jalan tanpa auditd dan CrowdSec, tetapi keduanya sangat disarankan: auditd melihat setiap program yang dijalankan (termasuk yang hanya hidup sekejap), CrowdSec mengenali serangan web dan SSH lalu bisa memblokirnya. **Pasang keduanya sebelum Sentinel** agar dikenali otomatis saat instalasi.

**1. auditd**
```sh
sudo apt-get install -y auditd && sudo systemctl enable --now auditd     # Ubuntu/Debian
sudo dnf install -y audit && sudo systemctl enable --now auditd          # RHEL/Rocky/Alma
```

**2. CrowdSec** (repositori resmi, lalu deteksi serangan web dan DDoS)
```sh
curl -s https://install.crowdsec.net | sudo sh
sudo apt-get install -y crowdsec                        # RHEL: sudo dnf install -y crowdsec
sudo cscli collections install crowdsecurity/http-dos  # deteksi DDoS lapisan web
sudo systemctl reload crowdsec
```
Saat dipasang, CrowdSec mengenali layanan yang ada (nginx, sshd, dll.) dan memasang aturannya. Sampai tahap ini CrowdSec hanya **mendeteksi**. Untuk memblokir, lihat [CrowdSec: memblokir serangan](#crowdsec-memblokir-serangan).

**3. Sentinel**, dengan aturan auditd bawaan:
```sh
git clone https://github.com/andrastuff/sentinel-guard.git
cd sentinel-guard
scripts/deploy.sh root@<alamat-server> -audit-rules     # atau Cara B di bawah, dengan: sudo ./sentinel install -audit-rules
```
Lanjutkan ke [Setelah instalasi](#setelah-instalasi).

auditd atau CrowdSec baru dipasang setelah Sentinel? auditd: jalankan `sudo sentinel install -audit-rules`. CrowdSec: lihat bagian [CrowdSec](#crowdsec) untuk membuat key-nya.

Server sudah punya auditd dan CrowdSec? Langsung pakai Cara A atau B.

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
- membuat konfigurasi `/etc/sentinel-guard/sentinel.conf` dari hasil deteksi server (bila belum ada; konfigurasi yang sudah ada tidak pernah ditimpa);
- mendaftarkan semua key SSH yang ada di server sebagai key tim;
- membuat key CrowdSec baca-saja bila CrowdSec terpasang;
- menulis panduan ini ke `/etc/sentinel-guard/PANDUAN.md` beserta status server tersebut, serta panduan ringkas AI agent ke `/etc/sentinel-guard/AGENT.md`.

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
| Mode senyap (mis. saat deploy): hanya critical dan realtime yang dikirim | `sentinel silence 30m deploy` (1m sampai 24h) |
| Akhiri mode senyap | `sentinel silence off` |
| Periksa konfigurasi | `sentinel doctor` |
| Ringkasan temuan 24 jam terakhir | `sentinel recent` (tambah `-json` untuk AI agent) |
| Kirim pesan uji | `sentinel test-notify` |
| Lihat panduan di server | `cat /etc/sentinel-guard/PANDUAN.md` |

### Daftar perintah
Semua perintah dijalankan sebagai root. Bantuan singkat: `sentinel help`.

| Perintah | Guna |
|---|---|
| `sentinel install [-audit-rules] [-no-start]` | Pasang atau upgrade: program, service, konfigurasi, panduan |
| `sentinel uninstall [-purge]` | Copot service dan program; `-purge` juga menghapus konfigurasi dan data |
| `sentinel set NAMA=nilai ...` | Ubah `sentinel.conf`; diperiksa dulu, salinan lama `.bak`, service di-restart |
| `sentinel set NAMA` | Isi rahasia (password, token) tanpa ditampilkan di layar |
| `sentinel keys` | Daftar key SSH di server: dikenal atau BELUM |
| `sentinel keys add <fingerprint>...` / `add all` | Tambah key anggota tim |
| `sentinel keys remove <fingerprint>...` | Hapus key dari daftar tim |
| `sentinel doctor` | Periksa konfigurasi, sumber, saluran, key usang |
| `sentinel test-notify` | Kirim pesan uji ke semua saluran |
| `sentinel recent [-since 24h\|7d\|2026-12-01] [-until ...] [-severity warn] [-rule ssh.] [-json]` | Ringkasan temuan terakhir (disimpan 14 hari) |
| `sentinel silence 30m [alasan]` | Mode senyap 1m–24h: hanya critical dan realtime yang dikirim |
| `sentinel silence off` / `status` | Akhiri atau lihat mode senyap |
| `sentinel scan-once [-from-start] [-only weblog,auditd] [-summary]` | Satu putaran pemeriksaan tanpa mengirim atau menyimpan; `-from-start` membaca log dari awal file (untuk menguji aturan) |
| `sentinel init [-force]` | Buat ulang `sentinel.conf` dan `known_keys.txt` dari deteksi server (biasanya cukup lewat `install`) |
| `sentinel run` | Menjalankan agen; dipakai oleh systemd, tidak perlu dijalankan manual |
| `sentinel version` | Versi program |

Semua perintah menerima `-config <file>` bila konfigurasi tidak di lokasi bawaan.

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

Ada dua file, keduanya di `/etc/sentinel-guard/` dan dibuat saat instalasi:

| File | Isi |
|---|---|
| `sentinel.conf` | Pengaturan: saluran, mode, jam ringkasan, dll. Setiap variabel dijelaskan di file itu |
| `rules.conf` | Daftar aturan deteksi: tingkat, realtime, atau dimatikan |

Mengubah `sentinel.conf`:
```sh
sentinel set NAMA=nilai             # diperiksa dulu, salinan lama disimpan (.bak), service di-restart
```
atau edit langsung dengan `nano`, lalu `sentinel doctor && systemctl restart sentinel-guard`. Cara yang sama berlaku untuk `rules.conf`.

### Mode
Mode mengatur seberapa sering pesan **selain** critical dan realtime dikirim. Critical dan realtime selalu dikirim saat itu juga. Bawaan: **medium**. Ganti dengan `sentinel set SENTINEL_MODE=low` (atau `medium`, `high`).

| Mode | Warn | Kejadian yang sama dirangkum tiap | Cocok untuk |
|---|---|---|---|
| `low` | hanya di ringkasan harian | 60 menit | server ramai, atau tim yang hanya ingin diganggu untuk hal genting |
| `medium` | satu pesan gabungan tiap 5 menit | 30 menit | sebagian besar server |
| `high` | dikirim dalam 1 menit | 10 menit | server sensitif, atau beberapa minggu setelah insiden |

Info selalu masuk ringkasan harian. Pengaturan yang diisi sendiri di `sentinel.conf` (rute, jeda) menang atas mode.

### Aturan (rules.conf)
Satu aturan per baris: `<aturan>  <tingkat>  [realtime]`. Di atas setiap baris ada penjelasan aturannya.
```
# Login SSH dengan key di luar daftar tim
ssh.login.unknown_key            critical

# Login SSH dengan key tim (masuk ringkasan harian & sentinel recent; tambahkan realtime bila perlu langsung)
ssh.login.known                  info

# Satu IP mengirim request sangat banyak (pemindaian)
#web.scan                        auto              <- # di awal = aturan dimatikan
```
- **tingkat**: `critical`, `warn`, `info`, atau `auto` (ditentukan sumbernya per kejadian; misalnya akses `.env` dari IP internal turun menjadi info).
- **realtime**: dikirim saat itu juga di mode apa pun, juga saat mode senyap. Critical selalu realtime.
- **Matikan** aturan dengan `#` di awal baris; hapus `#` untuk menyalakan lagi.
- Saat upgrade, penjelasan dan aturan baru ditambahkan otomatis; pilihan Anda tidak diubah.

**Yang dikirim saat itu juga (bawaan):**

| Kelompok | Aturan |
|---|---|
| SSH | login dengan key asing (`ssh.login.unknown_key`), login dengan password (`ssh.login.password`), login dari localhost (`ssh.login.loopback`), key baru di authorized_keys (`persistence.ssh_key_unknown`) |
| File dan sistem | isi file cocok pola backdoor (`persistence.ioc`); perubahan sshd_config, sudoers, PAM, user/password, ld.so.preload, skrip startup, modul kernel, log sistem, aturan audit (`audit.*`, `persistence.modified` untuk file kritis) |
| Proses | program dari /tmp (`process.tmp_exec`), file setuid di /tmp (`process.tmp_setuid`), shell atau alat jaringan dijalankan user web (`process.unexpected_user`, `audit.web_exec`) |
| Web dan aplikasi | webshell dijawab sukses (`web.ioc_hit`), file .php selain index.php dijalankan (`web.php_exec`), `.env`/`.git`/bucket diakses dari luar (`web.sensitive_ok`), RCE di log aplikasi (`applog.rce_signature`), **aksi admin** seperti buat admin atau reset password (`web.admin_action`, realtime) |
| Lainnya | CrowdSec memblokir percobaan exploit (`crowdsec.decision_exploit`), Vault tersegel (`service.vault_sealed`) |

Daftar lengkap beserta tingkatnya: `cat /etc/sentinel-guard/rules.conf`. Penjelasan tiap aturan: `docs/DETECTIONS.md`.

### Pengaturan lain
| Variabel | Bawaan | Guna |
|---|---|---|
| `SENTINEL_ROUTE_CRITICAL` / `_WARN` / `_INFO` | ikut mode | Ke mana tiap tingkat dikirim: `all`, `email`, `telegram`, `digest` |
| `SENTINEL_DIGEST_AT` | `07:00` | Jam ringkasan harian, atau `off` |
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

Opsional: `sentinel set CROWDSEC_ALERT_DETAILS=on` menambahkan detail serangan ke alert (path yang diserang, metode, jumlah event). Untuk ini Sentinel membaca alert memakai kredensial mesin CrowdSec (`/etc/crowdsec/local_api_credentials.yaml`). Kredensial itu sebenarnya bisa menulis ke CrowdSec, walau Sentinel hanya membaca; karena itu bawaannya mati.

Keputusan CrowdSec biasa (pemindai, brute-force) masuk ringkasan harian (`crowdsec.decision`, info). Percobaan eksploit (`crowdsec.decision_exploit`) tetap critical dan dikirim saat itu juga.

### CrowdSec: memblokir serangan
CrowdSec sendiri hanya memutuskan "IP ini di-ban"; yang benar-benar memblokir adalah **bouncer**. Tanpa bouncer, IP yang di-ban tetap bisa mengakses server. Sentinel tidak memblokir apa pun; bagian ini opsional dan berdiri sendiri.

**Akses langsung ke server** (SSH, port yang terbuka ke internet):
```sh
sudo apt-get install -y crowdsec-firewall-bouncer-iptables   # RHEL: dnf install crowdsec-firewall-bouncer-iptables
```
Bila ada Docker, tambahkan `DOCKER-USER` di `iptables_chains` pada `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml`, lalu `sudo systemctl restart crowdsec-firewall-bouncer`. Bouncer ini juga menerapkan blocklist komunitas CrowdSec.

**Situs di belakang CDN atau tunnel (mis. Cloudflare):** koneksi yang sampai ke server berasal dari CDN, jadi firewall bouncer tidak bisa memblokir pengunjung. Pilihannya:
- Blokir di CDN (bouncer Cloudflare, butuh API token akun Cloudflare). Paling efektif untuk DDoS besar karena trafik dihentikan sebelum sampai ke server.
- Blokir di nginx berdasarkan IP asli (`real_ip`). Bila nginx punya modul lua, pakai `crowdsec-nginx-bouncer`. Bila tidak (mis. nginx bawaan Ubuntu 22.04), pakai `contrib/crowdsec-nginx-deny/`: CrowdSec custom bouncer menulis daftar `deny` nginx dan me-reload nginx hanya bila isinya berubah dan `nginx -t` lolos:
  ```sh
  sudo apt-get install -y crowdsec-custom-bouncer
  sudo install -m 0755 contrib/crowdsec-nginx-deny/crowdsec-nginx-deny /usr/local/sbin/
  sudo install -d -m 0755 /var/lib/nginx-deny
  echo 'include /var/lib/nginx-deny/*.conf;' | sudo tee /etc/nginx/conf.d/00-dynamic-deny.conf
  sudo nginx -t && sudo systemctl reload nginx
  # salin isi contrib/crowdsec-nginx-deny/crowdsec-custom-bouncer.yaml.example ke
  # /etc/crowdsec/bouncers/crowdsec-custom-bouncer.yaml, lalu:
  echo "*/5 * * * * root /usr/local/sbin/crowdsec-nginx-deny sync" | sudo tee /etc/cron.d/crowdsec-nginx-deny
  sudo systemctl restart crowdsec-custom-bouncer
  ```
  Daftar `deny` sengaja ditulis di `/var/lib/nginx-deny/`, bukan di `/etc/nginx/`: `/etc/nginx` diawasi auditd (`nginx_conf`) dan Sentinel, sehingga setiap ban otomatis akan menjadi notifikasi. Skrip lain yang menulis daftar blokir otomatis (mis. action fail2ban) sebaiknya menaruh filenya di folder yang sama.

Sebelum menyalakan pemblokiran:
- **Whitelist IP sendiri:** IP server, kantor/VPN, dan rentang IP CDN (`/etc/crowdsec/parsers/s02-enrich/`). Ban pada IP CDN memutus seluruh situs.
- **Pengguna seluler berbagi IP (CGNAT).** Ban karena gagal login atau 404 beruntun bisa ikut memblokir banyak pengguna asli. Contoh konfigurasi di `contrib/` hanya memblokir DoS, eksploit, dan ban manual di web. Skenario `http-dos-switching-ua` sebaiknya disimulasikan saja: `sudo cscli simulation enable crowdsecurity/http-dos-switching-ua`.
- **Ban manual di web:** alasannya harus memuat kata `manual`, mis. `sudo cscli decisions add -i 1.2.3.4 -d 4h -R "manual: spam form"`. Hapus dengan `sudo cscli decisions delete -i 1.2.3.4`.

### Webhook (opsional)
Untuk meneruskan semua kejadian ke sistem lain (SIEM, SOAR): `sentinel set WEBHOOK_URL=https://...` dan `sentinel set WEBHOOK_TOKEN`. Format data: `schemas/event.v1.json`.

## Upgrade dan copot

Upgrade: ambil versi terbaru, lalu pasang ulang. Nilai konfigurasi dan pilihan di `rules.conf` tidak diubah; penjelasannya diperbarui (salinan lama disimpan sebagai `.bak`).
```sh
git pull
scripts/deploy.sh root@<alamat-server>
```
(Cara B: di server jalankan `git pull`, `go build -o sentinel ./cmd/sentinel`, lalu `sudo ./sentinel install`.)

Kembali ke versi lama tidak didukung langsung: setiap upgrade bisa memperbarui format database di `/var/lib/sentinel-guard/spool.db`, dan versi lama menolak membukanya. Bila terpaksa kembali, hentikan service, pindahkan `spool.db` ke tempat lain, lalu pasang versi lama. Antrean pesan yang belum terkirim, riwayat `sentinel recent`, dan baseline file akan dibuat ulang dari awal.

Copot:
```sh
sudo sentinel uninstall          # hapus service dan program; konfigurasi tetap
sudo sentinel uninstall -purge   # hapus semuanya, termasuk konfigurasi dan data
```

## Lokasi file

### Di server yang dipantau

| Apa | Di mana |
|---|---|
| Pengaturan | `/etc/sentinel-guard/sentinel.conf` |
| Daftar aturan | `/etc/sentinel-guard/rules.conf` |
| Key SSH tim yang sah | `/etc/sentinel-guard/known_keys.txt` |
| Panduan operasional manusia | `/etc/sentinel-guard/PANDUAN.md` |
| Panduan operasional AI agent (`sentinel recent`, investigasi) | `/etc/sentinel-guard/AGENT.md` |
| Program | `/opt/sentinel-guard/sentinel` (perintah `sentinel`) |
| Antrean, histori 14 hari, dan state | `/var/lib/sentinel-guard` |
| Service | `sentinel-guard` |

### Di repositori & mesin AI agent (bukan file daemon di server)

- [`skills/sentinel-guard/SKILL.md`](skills/sentinel-guard/SKILL.md) — template skill siap pakai untuk **disalin ke mesin/katalog AI agent** (mis. Claude Code atau Codex) agar AI agent tahu alur menghubungkan SSH ke server lalu menjalankan `sentinel doctor` dan `sentinel recent -since 24h -json`. Tidak ikut di-install ke `/etc/sentinel-guard/` karena fungsinya di sisi AI client (di server sudah tersedia `/etc/sentinel-guard/AGENT.md`).

Daftar lengkap aturan deteksi: `docs/DETECTIONS.md`.
