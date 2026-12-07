package config

import "time"

// Defaults mengembalikan konfigurasi bawaan. Daftar pola diambil dari insiden
// nyata Desember 2026 (lihat docs/DETECTIONS.md) dan bisa ditimpa per host.
func Defaults() Config {
	return Config{
		StateDir:       "/var/lib/sentinel-guard",
		HeartbeatEvery: 30 * time.Second,
		Spool:          Spool{MaxBytes: 256 * 1024 * 1024, MaxAge: 72 * time.Hour},
		Webhook:        Webhook{Timeout: 10 * time.Second},
		Notify: Notify{
			MinSeverity: "warn", Cooldown: 15 * time.Minute, DigestHour: 7,
			DeadmanEvery: 5 * time.Minute, SendTimeout: 20 * time.Second,
		},
		Collectors: Collectors{
			SSH: SSH{Enabled: true, Every: 5 * time.Second, AuthLog: "/var/log/auth.log"},
			Persistence: Persistence{
				Enabled: true, Every: time.Minute,
				Watch: []Watch{
					{Glob: "/root/.ssh/authorized_keys*", Severity: "critical"},
					{Glob: "/home/*/.ssh/authorized_keys*", Severity: "critical"},
					{Glob: "/var/www/.ssh/authorized_keys*", Severity: "critical"},
					{Glob: "/etc/passwd", Severity: "critical"},
					{Glob: "/etc/group", Severity: "warn"},
					{Glob: "/etc/sudoers", Severity: "critical"},
					{Glob: "/etc/sudoers.d/*", Severity: "critical"},
					{Glob: "/etc/ld.so.preload", Severity: "critical"},
					{Glob: "/etc/ssh/sshd_config", Severity: "warn"},
					{Glob: "/etc/ssh/sshd_config.d/*", Severity: "warn"},
					{Glob: "/etc/pam.d/*", Severity: "warn"},
					{Glob: "/var/spool/cron/crontabs/*", Severity: "critical"},
					{Glob: "/etc/crontab", Severity: "warn"},
					{Glob: "/etc/cron.d/*", Severity: "warn"},
					{Glob: "/etc/systemd/system/*.service", Severity: "warn"},
					{Glob: "/etc/systemd/system/*.timer", Severity: "warn"},
					{Glob: "/etc/systemd/system/*/*.service", Severity: "warn"},
					{Glob: "/etc/nginx/conf.d/*", Severity: "warn"},
					{Glob: "/etc/nginx/sites-enabled/*", Severity: "warn"},
					{Glob: "/etc/php/*/fpm/pool.d/*", Severity: "warn"},
					{Glob: "/var/www/*/bootstrap/cache/*.php", Severity: "warn", ScanIOC: true},
					{Glob: "/var/www/*/public/*.php", Severity: "critical", ScanIOC: true},
					{Glob: "/var/www/*/.env", Severity: "warn"},
					{Glob: "/var/www/*/src/.env", Severity: "warn"},
				},
				IOC: []string{
					`X_ARTX`,
					`@?system\(\s*['"]`,
					`\b(eval|assert)\s*\(\s*(base64_decode|gzinflate|str_rot13|\$_(POST|GET|REQUEST|COOKIE))`,
					`chmod\s+[0-7]*4[0-7]{3}\b`,
					`/tmp/\.[A-Za-z0-9_]+bash`,
				},
			},
			Process: Process{
				Enabled: true, Every: 15 * time.Second, ProcRoot: "/proc",
				WatchUsers: []string{"www-data"},
				Allow: []string{
					`^php-fpm`,
					`^nginx`,
					`^(/usr/bin/)?php[0-9.]* (/var/www/[^ ]+/)?artisan `,
					`^'?(/usr/bin/)?php[0-9.]*'? '?artisan'? `,
					`^/bin/sh -c (/usr/bin/)?php[0-9.]* /var/www/[^ ]+/artisan schedule:run`,
					`^sh -c '?(/usr/bin/)?php[0-9.]*'? '?artisan'?`,
				},
				TmpDirs: []string{"/tmp", "/var/tmp", "/dev/shm"},
			},
			Listen: Listen{Enabled: true, Every: time.Minute, ProcRoot: "/proc"},
			WebLog: WebLog{
				Enabled: true, Every: time.Minute,
				Globs: []string{"/var/log/nginx/*access.log"},
				IOC:   []string{`0977e30b`, `/artx[^/ ]*\.php`, `tun9f4`, `hi54378`, `zzp54376`, `fwd68`, `health_check_9f4c2`},
				PHPAllow: []string{
					`^/index\.php(\?|$)`,
				},
				SensitiveOK: []string{
					`[?&]list-type=2`,
					`^/minio/admin/`,
					`^/_ignition/execute-solution`,
					`^/\.env(\.|\?|$)`,
					`^/\.git/`,
					`^/storage/framework/sessions/`,
				},
				AdminAction: []string{
					`^POST [^ ]*/admin/users(\?|$)`,
					`^(PUT|PATCH|POST) [^ ]*/admin/users/[^ ]*(reset|password|unban|role)`,
					`^(POST|PUT|PATCH|DELETE) [^ ]*/roles?(/|\?|$)`,
				},
				ScanThreshold: 600,
				EnumThreshold: 60,
			},
			AppLog: AppLog{
				Enabled: true, Every: time.Minute,
				Globs: []string{"/var/www/*/storage/logs/laravel*.log"},
				RCE: []string{
					`ERROR: (system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec)\(\)`,
					`PendingResourceRegistration->__destruct`,
					`RequiredIf\.php.*call_user_func`,
					`Call to undefined function (system|exec|shell_exec|passthru|proc_open)\(`,
				},
				DecryptThreshold: 10,
			},
			Vault: Vault{Enabled: false, Every: time.Minute, Addr: "http://127.0.0.1:8200"},
		},
	}
}
