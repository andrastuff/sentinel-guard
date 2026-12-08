# Katalog deteksi

Revisi 2026-12-07. Aturan diturunkan dari insiden nyata pada server aplikasi web produksi (Nov–Des 2026). Tingkat tiap aturan, tanda `realtime`, dan aturan yang dimatikan diatur per host di `/etc/sentinel-guard/rules.conf` (`<aturan> <critical|warn|info|auto> [realtime]`, `#` di awal = mati).

## SSH, file, proses, jaringan
| rule_id | Sumber | Severity | Memicu bila | Pelajaran dari insiden |
|---|---|---|---|---|
| `ssh.login.loopback` | ssh | critical | Login SSH berhasil dari `127.0.0.1`/`::1` | Penyerang naik dari webshell user web ke root lewat `ssh root@localhost` |
| `ssh.login.password` | ssh | critical | Login dengan password/keyboard-interactive | Server seharusnya hanya menerima key |
| `ssh.login.unknown_key` | ssh | critical | Fingerprint tidak ada di `known_keys.txt` | Key penyerang dengan komentar palsu |
| `ssh.login.known` | ssh | info | Login dengan key tim (label ditampilkan) | Jejak aktivitas harian |
| `persistence.added/modified/removed` | persistence | per daftar | Hash/mode/owner file penting berubah (`WATCH_*` + profil) | `authorized_keys`, crontab, cache bootstrap framework, unit systemd |
| `persistence.ioc` | persistence | critical | Isi file cocok pola webshell/backdoor atau `IOC_FILE_STRINGS` | Payload `@system(...)` di file cache framework |
| `persistence.ssh_key_unknown` | persistence | critical | `authorized_keys` memuat key di luar `known_keys.txt` | Empat pubkey ditanam di root |
| `persistence.baseline` | persistence | info | Baseline pertama dibuat | — |
| `process.tmp_exec` | process | critical | Proses berjalan dari `/tmp`, `/var/tmp`, `/dev/shm` | Tunnel dan shell setuid di folder sementara |
| `process.unexpected_user` | process | critical / warn | Proses user web di luar `WEB_EXEC_ALLOW`. Critical bila shell, alat jaringan, interpreter, atau alat recon; selain itu warn | `bash -c …base64 -d \| bash`, `grep -r` kredensial, `ncat` |
| `process.tmp_setuid` | process | critical | File setuid/setgid di folder sementara | `chmod 4755` pada salinan bash |
| `network.listen_new` | listen | warn | Port TCP listen baru dibanding baseline | Server PHP di port tinggi, `ncat -l` |

## Web dan aplikasi
| rule_id | Sumber | Severity | Memicu bila | Pelajaran dari insiden |
|---|---|---|---|---|
| `web.ioc_hit` | weblog | critical | Path `IOC_WEB_PATHS` atau nama webshell umum dijawab 2xx. Tidak pernah diturunkan | Webshell aktif |
| `web.ioc_blocked` | weblog | info | Path penanda ditolak atau dialihkan (3xx/4xx/444), dihitung | Botnet ±1 request/7 detik dari ratusan IP |
| `web.php_exec` | weblog | critical | Profil php: file `.php` selain entrypoint dijawab 2xx | Webshell berbagai nama di folder publik |
| `web.catch_all` | weblog | warn | ≥10 path `.php` berbeda dijawab 200 dengan ukuran sama pada satu vhost: SPA/fallback, digabung jadi satu pesan | Beberapa webshell kecil berisi sama tetap dilaporkan satu per satu (`web.php_exec`) |
| `web.sensitive_ok` | weblog | critical | Listing bucket, `/minio/admin/`, `/.env`, `/.git/`, `_ignition` dijawab 2xx | Bucket object storage di-list dan diunduh |
| `web.admin_action` | weblog | warn | Buat user admin, reset password, unban, ubah role (2xx), plus `WEBLOG_ADMIN_PATHS` | Akun admin palsu dibuat |
| `web.id_enum` | weblog | warn | Satu IP ≥ `WEBLOG_ENUM_THRESHOLD` request ber-ID per menit | Ratusan dokumen diunduh lewat `?id=` |
| `web.scan` | weblog | warn | Satu IP ≥ `WEBLOG_SCAN_THRESHOLD` request per menit | ±17 ribu request dari satu IP |
| `applog.rce_signature` | applog | critical | Error `system()`/`exec()`, gadget deserialisasi, dll. | RCE lewat cookie |
| `applog.decrypt_burst` | applog | warn | Lonjakan DecryptException/MAC invalid | Percobaan cookie palsu |

Request dari `WEBLOG_TRUSTED_IPS` (bawaan: loopback + IP host, termasuk IP publik dari metadata cloud bila server di belakang NAT) untuk `sensitive_ok`, `admin_action`, `scan`, dan `id_enum` diturunkan ke info: panggilan internal SDK. `web.ioc_hit` tetap critical.

## auditd
| rule_id | Severity | Memicu bila |
|---|---|---|
| `audit.<key>` | dari key | Perubahan/eksekusi yang cocok aturan audit. Key bawaan: **critical** `ssh_keys sshd_config identity sudoers pam ld_preload init tmp_exec setuid_chmod web_setuid kernel_modules log_tamper audit_conf audit_tools`; **warn** `cron systemd supervisor shell_profile hosts app_env nginx_conf apache_conf php_conf firewall docker_conf crowdsec_conf app_code app_bootstrap`; **info** `net_tool docker_cli ptrace app_public app_storage`; `user_cmd` diabaikan. Key milik host lewat `AUDITD_*_KEYS` |
| `audit.web_exec` | critical / warn / info | Program dijalankan user web. Critical: perintah mencurigakan di luar `WEB_EXEC_ALLOW` dari request web (tanpa sesi login). Warn: sama, tetapi dari cron/sesi login. Info: lainnya |
| `audit.overflow` | warn | Lebih dari 200 temuan dalam satu putaran: sisanya diringkas |

Rahasia di baris perintah (`hvs.`, `Bearer`, `AKIA…`, `ghp_`, private key, `user:pass@`) disamarkan sebelum dikirim.

## CrowdSec
| rule_id | Severity | Memicu bila |
|---|---|---|
| `crowdsec.decision_exploit` | critical | Keputusan baru dengan skenario CVE/exploit/RCE/webshell/SQLi |
| `crowdsec.decision` | info | Keputusan baru lainnya dari deteksi lokal (pemindai, brute-force): masuk ringkasan harian |
| `crowdsec.decision_manual` | info | Keputusan dari `cscli` atau console |
| `crowdsec.overflow` | warn | Terlalu banyak keputusan dalam satu putaran |

Keputusan dari blocklist komunitas (`CROWDSEC_IGNORE_ORIGINS`, bawaan `CAPI,lists`) diabaikan. Saat pertama berjalan, keputusan yang sudah ada dijadikan baseline (tidak dilaporkan).

## Layanan
| rule_id | Severity | Memicu bila |
|---|---|---|
| `service.vault_sealed` | critical | `/v1/sys/seal-status` → sealed |
| `service.vault_unreachable` | warn | Vault tidak menjawab |
| `service.vault_recovered` | warn | Kembali unsealed |

## Perilaku notifikasi
- **Rute** per severity: `SENTINEL_ROUTE_CRITICAL/WARN/INFO` (`all`, `telegram`, `email`, `digest`). Bawaan: critical dan warn ke semua saluran, info hanya ke ringkasan.
- **Critical** dan aturan **realtime** (bawaan: `web.admin_action`) dikirim saat itu juga ke semua saluran, di mode apa pun dan juga saat mode senyap. Login SSH tim yang sah (`ssh.login.known`) bawaannya bertingkat `info` (masuk ringkasan harian; tambahkan `realtime` di `rules.conf` bila ingin langsung dikirim).
- **Warn** dikumpulkan per jendela jam tetap `SENTINEL_WARN_DELAY` (mode medium: 5m; low: ke ringkasan; high: 1m), jadi paling banyak satu pesan warn per jendela.
- **Penggabungan**: kunci sama dalam `SENTINEL_COOLDOWN` (mode medium: 30m; low: 60m; high: 10m) tidak dikirim ulang. Saat jendela berakhir, satu pesan "Masih berlangsung (+N)" berisi jumlah, rentang waktu, dan IP teratas.
- **Ringkasan harian** jam `SENTINEL_DIGEST_AT` (zona `SENTINEL_TZ`): semua kejadian 24 jam, dikelompokkan per severity.
- **Mode senyap** (`sentinel silence 30m`): hanya critical dan realtime yang dikirim (ditandai), sisanya masuk ringkasan.
- Gagal kirim → dicoba ulang (30 detik, lalu dua kali lipat hingga 30 menit), bertahan saat restart (SQLite).
- **Dead-man**: ping `DEADMAN_URL` tiap `SENTINEL_DEADMAN_EVERY`; `/fail` bila ada sumber error.

Uji pada log satu hari insiden (±4.300 temuan): ±100 pesan langsung + ±65 rollup, alih-alih ribuan.

## Batasan yang diketahui
- **Penyerang root bisa mematikan agen.** Mitigasi: dead-man eksternal, file agen sendiri dipantau, aturan auditd `audit_conf`/`audit_tools`. Agen di host yang sudah dibobol bukan pengganti pemantauan dari luar.
- Tanpa auditd, proses yang hidup lebih singkat dari 15 detik bisa lolos dari sumber `process`.
- Saat rotasi log, baris yang ditulis ke file lama setelah putaran terakhir dan sebelum rotasi tidak terbaca.
- Ambang `web.scan`/`web.id_enum`/`applog.decrypt_burst` dihitung per putaran sumber, bukan jendela geser.
- Login SSH dibaca dari `auth.log`/`secure` (rsyslog). Host tanpa rsyslog butuh sumber journald (belum ada).
- `known_keys.txt` harus diperbarui saat tim merotasi key; bila kosong, deteksi key asing nonaktif (`doctor` memberi peringatan).
- File yang diunggah ke object storage lalu diakses lewat URL bertanda tangan tidak terlihat sebagai `.php` di folder publik: aturan upload harus ditegakkan di aplikasi.
