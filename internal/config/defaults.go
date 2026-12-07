package config

import "time"

// SuspiciousExec adalah nama program yang hampir tidak pernah wajar dijalankan
// oleh user aplikasi web, apa pun bahasanya: shell, alat jaringan/tunnel,
// interpreter untuk one-liner, dan perintah pengintaian. Pengecualian per
// aplikasi lewat WEB_EXEC_ALLOW atau profil.
var SuspiciousExec = []string{
	"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox",
	"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp", "ftp", "tftp",
	"python", "python2", "python3", "perl", "ruby", "lua", "php", "node",
	"base64", "xxd", "openssl", "gcc", "cc", "make",
	"whoami", "id", "uname", "hostname", "ifconfig", "ip", "netstat", "ss", "nmap",
	"chisel", "frpc", "ngrok", "crontab", "useradd", "passwd", "chmod", "chown",
}

// Defaults mengembalikan konfigurasi dasar yang berlaku di host Linux mana pun.
// Pola khusus stack (nginx, PHP, Laravel, Node, ...) ditambahkan oleh profil;
// pola khusus satu insiden ditulis pengguna di IOC_WEB_PATHS/IOC_FILE_STRINGS.
func Defaults() Config {
	return Config{
		StateDir:       "/var/lib/sentinel-guard",
		HeartbeatEvery: 30 * time.Second,
		Location:       time.Local,
		Spool:          Spool{MaxBytes: 256 * 1024 * 1024, MaxAge: 72 * time.Hour},
		Webhook:        Webhook{Timeout: 10 * time.Second},
		Notify: Notify{
			Cooldown: 15 * time.Minute, DigestHour: 7, WarnDelay: 2 * time.Minute,
			DeadmanEvery: 5 * time.Minute, SendTimeout: 20 * time.Second,
		},
		Rules: Rules{Severity: map[string]string{}, Realtime: map[string]bool{}},
		Collectors: Collectors{
			SSH: SSH{Every: 5 * time.Second, AuthLog: "/var/log/auth.log"},
			Persistence: Persistence{
				Every: time.Minute,
				Watch: []Watch{
					{Glob: "/root/.ssh/authorized_keys*", Severity: "critical"},
					{Glob: "/home/*/.ssh/authorized_keys*", Severity: "critical"},
					{Glob: "/var/www/.ssh/authorized_keys*", Severity: "critical"},
					{Glob: "/etc/passwd", Severity: "critical"},
					{Glob: "/etc/shadow", Severity: "warn"},
					{Glob: "/etc/group", Severity: "warn"},
					{Glob: "/etc/sudoers", Severity: "critical"},
					{Glob: "/etc/sudoers.d/*", Severity: "critical"},
					{Glob: "/etc/ld.so.preload", Severity: "critical"},
					{Glob: "/etc/ssh/sshd_config", Severity: "warn"},
					{Glob: "/etc/ssh/sshd_config.d/*", Severity: "warn"},
					{Glob: "/etc/pam.d/*", Severity: "warn"},
					{Glob: "/var/spool/cron/crontabs/*", Severity: "critical"},
					{Glob: "/var/spool/cron/*", Severity: "critical"},
					{Glob: "/etc/crontab", Severity: "warn"},
					{Glob: "/etc/cron.d/*", Severity: "warn"},
					{Glob: "/etc/systemd/system/*.service", Severity: "warn"},
					{Glob: "/etc/systemd/system/*.timer", Severity: "warn"},
					{Glob: "/etc/systemd/system/*/*.service", Severity: "warn"},
					{Glob: "/etc/supervisor/conf.d/*", Severity: "warn"},
					{Glob: "/etc/profile.d/*", Severity: "warn"},
					{Glob: "/etc/rc.local", Severity: "critical"},
					{Glob: "/var/www/*/.env", Severity: "warn"},
					{Glob: "/var/www/*/*/.env", Severity: "warn"},
					{Glob: "/srv/*/.env", Severity: "warn"},
					// Perlindungan diri: konfigurasi, binary, dan unit agen.
					{Glob: "/etc/sentinel-guard/*", Severity: "critical"},
					{Glob: "/opt/sentinel-guard/sentinel", Severity: "critical"},
					{Glob: "/etc/systemd/system/sentinel-guard.service", Severity: "critical"},
				},
				IOC: []string{
					`@?\b(system|passthru|shell_exec|proc_open|popen)\(\s*['"$]`,
					`\b(eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13|\$_(POST|GET|REQUEST|COOKIE))`,
					`chmod\s+[0-7]*4[0-7]{3}\b`,
					`/tmp/\.[A-Za-z0-9_]+bash`,
					`bash\s+-i\s+>&\s*/dev/tcp/`,
				},
			},
			Process: Process{
				Every: 15 * time.Second, ProcRoot: "/proc",
				Suspicious: SuspiciousExec,
				TmpDirs:    []string{"/tmp", "/var/tmp", "/dev/shm"},
			},
			Listen: Listen{Every: time.Minute, ProcRoot: "/proc"},
			WebLog: WebLog{
				Every: time.Minute,
				IOC: []string{
					`(?i)/(c99|r57|wso[0-9]*|b374k|alfa[a-z0-9]*|webshell|shell|cmd|bypass|mini)\.php(\?|$)`,
				},
				PHPAllow: []string{`^/index\.php(\?|$)`},
				SensitiveOK: []string{
					`[?&]list-type=2`,
					`^/minio/admin/`,
					`^/\.env(\.|\?|$)`,
					`^/\.git/`,
					`^/\.aws/`,
					`^/server-status`,
					`^/debug/pprof`,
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
				Every: time.Minute,
				RCE: []string{
					`ERROR: (system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec)\(\)`,
					`Call to undefined function (system|exec|shell_exec|passthru|proc_open)\(`,
					`PendingResourceRegistration->__destruct`,
					`RequiredIf\.php.*call_user_func`,
				},
				DecryptThreshold: 10,
			},
			Audit: Audit{
				Every: 5 * time.Second, Log: "/var/log/audit/audit.log",
				KeySeverity: DefaultAuditKeys(),
			},
			CrowdSec: CrowdSec{
				Every: 30 * time.Second, LAPI: "http://127.0.0.1:8080",
				IgnoreOrigins: []string{"CAPI", "lists"},
			},
			Vault: Vault{Every: time.Minute},
		},
	}
}

// DefaultAuditKeys memetakan key aturan audit ke severity. Nama key sama
// dengan template packaging/audit/sentinel.rules. "ignore" = tidak dilaporkan.
func DefaultAuditKeys() map[string]string {
	m := map[string]string{}
	for _, k := range []string{
		"ssh_keys", "sshd_config", "identity", "sudoers", "pam", "ld_preload", "init",
		"tmp_exec", "setuid_chmod", "www_setuid", "web_setuid", "kernel_modules", "log_tamper",
		"audit_conf", "audit_tools",
	} {
		m[k] = "critical"
	}
	for _, k := range []string{
		"cron", "systemd", "supervisor", "shell_profile", "hosts", "app_env",
		"nginx_conf", "apache_conf", "php_conf", "firewall", "docker_conf", "crowdsec_conf", "app_code", "app_bootstrap",
	} {
		m[k] = "warn"
	}
	for _, k := range []string{"net_tool", "docker_cli", "ptrace", "app_public", "app_storage"} {
		m[k] = "info"
	}
	m["user_cmd"] = "ignore"
	// www_exec/web_exec dinilai per perintah oleh collector, bukan per key.
	m["www_exec"] = "exec"
	m["web_exec"] = "exec"
	return m
}
