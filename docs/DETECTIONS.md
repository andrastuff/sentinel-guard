# Katalog deteksi

Revisi 2026-12-07. Aturan diturunkan dari insiden nyata pada server aplikasi web produksi (Nov–Des 2026). Severity bawaan bisa ditimpa per host lewat `[rules.severity]` (`"off"` mematikan).

| rule_id | Collector | Severity | Memicu bila | Pelajaran dari insiden |
|---|---|---|---|---|
| `ssh.login.loopback` | ssh | critical | Login SSH berhasil dari `127.0.0.1`/`::1` | Penyerang naik dari webshell www-data ke root lewat `ssh root@localhost`  |
| `ssh.login.password` | ssh | critical | Login dengan password/keyboard-interactive | Server seharusnya hanya menerima key |
| `ssh.login.unknown_key` | ssh | critical | Fingerprint tidak ada di `known_keys.txt` | Key `artxroot`, `www-data@…` |
| `ssh.login.known` | ssh | info | Login dengan key tim (label ditampilkan) | Jejak aktivitas harian |
| `persistence.added/modified/removed` | persistence | per glob | Hash/mode/owner file sensitif berubah | `authorized_keys`, crontab, `bootstrap/cache/services.php`, unit systemd |
| `persistence.ioc` | persistence | critical | Isi file (`scan_ioc`) cocok pola webshell/backdoor | Payload `@system(...)` + `X_ARTX_THOT` di `services.php` |
| `persistence.ssh_key_unknown` | persistence | critical | `authorized_keys` memuat key di luar `known_keys.txt` | 4 pubkey ditanam di root |
| `persistence.baseline` | persistence | info | Baseline pertama dibuat | — |
| `process.tmp_exec` | process | critical | Proses berjalan dari `/tmp`, `/var/tmp`, `/dev/shm` | `chisel`, `.rootbash`, `.kd` |
| `process.unexpected_user` | process | critical | Proses milik `www-data` di luar allowlist (php-fpm, nginx, artisan) | `bash -c …base64 -d \| bash`, `grep -r` kredensial, `ncat` |
| `process.tmp_setuid` | process | critical | File setuid/setgid di direktori sementara | `/tmp/.rootbash` (chmod 4755) |
| `network.listen_new` | listen | warn | Port TCP listen baru dibanding baseline | PHP server :18080, `ncat -l 2222` |
| `web.ioc_hit` | weblog | critical | Path penanda penyerang dijawab < 400 | `/0977e30b.php`, `artx*.php` |
| `web.ioc_blocked` | weblog | info | Path penanda ditolak (4xx/444), dihitung | Botnet ±1 request/7 detik dari 616 IP |
| `web.php_exec` | weblog | critical | File `.php` selain `index.php` dijawab 2xx | Webshell di `public/` |
| `web.sensitive_ok` | weblog | critical | Listing bucket, `/minio/admin/`, `/.env`, `/.git/`, `_ignition` dijawab 2xx | Bucket object storage di-list & diunduh; admin API MinIO diakses |
| `web.admin_action` | weblog | warn | Buat user admin, reset password, unban, ubah role (2xx) | Akun admin palsu dibuat, akun pengguna diubah |
| `web.id_enum` | weblog | warn | Satu IP ≥ `enum_threshold` request ber-ID per interval | Ratusan invoice diunduh lewat endpoint `?id=` |
| `web.scan` | weblog | warn | Satu IP ≥ `scan_threshold` request per interval | ±17 ribu request dari satu IP |
| `applog.rce_signature` | applog | critical | Error `system()`/`exec()`, `PendingResourceRegistration->__destruct`, dll. | RCE deserialisasi cookie |
| `applog.decrypt_burst` | applog | warn | ≥ `decrypt_threshold` DecryptException/MAC invalid per interval | Percobaan cookie palsu |
| `service.vault_sealed` | vault | critical | `/v1/sys/seal-status` → sealed | Aplikasi tidak bisa membaca secret |
| `service.vault_unreachable` | vault | warn | Vault tidak menjawab | — |
| `service.vault_recovered` | vault | warn | Kembali unsealed | — |

## Perilaku notifikasi
- `severity >= notify.min_severity` → outbox email/Telegram segera. Alert yang jatuh tempo bersamaan digabung dalam **satu** pesan.
- Kunci dedup sama dalam `notify.cooldown` → ditahan; jumlahnya ditulis pada alert berikutnya ("+N kejadian serupa").
- Severity di bawah ambang → digest harian jam `notify.digest_hour`.
- Gagal kirim → dicoba ulang (30 detik, lalu dua kali lipat hingga 30 menit), bertahan saat restart (SQLite).
- Dead-man: ping `DEADMAN_URL` tiap `notify.deadman_every`; `/fail` bila ada collector error.

## Batasan yang diketahui
- **Penyerang root bisa mematikan agen.** Mitigasi: dead-man eksternal + persistence watch atas file agen sendiri. Agen di host yang sudah dibobol bukan pengganti pemantauan dari luar.
- Proses yang hidup lebih singkat dari `collectors.process.every` (15 detik) bisa lolos. auditd belum dipakai.
- Saat rotasi log, baris yang ditulis ke file lama setelah putaran terakhir dan sebelum rotasi tidak terbaca.
- Ambang `web.scan`/`web.id_enum`/`applog.decrypt_burst` dihitung per interval collector, bukan jendela geser.
- Login SSH dibaca dari `auth.log` (rsyslog). Host tanpa rsyslog butuh collector journald (belum ada).
- `known_keys.txt` harus diperbarui saat tim merotasi key; bila kosong, deteksi key asing nonaktif (`check-config` memberi peringatan).
