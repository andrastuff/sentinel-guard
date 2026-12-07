package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/config"
)

// AuditRulesPath adalah lokasi aturan audit yang dipasang sentinel init -audit-rules.
const AuditRulesPath = "/etc/audit/rules.d/60-sentinel-guard.rules"

// RenderAuditRules membuat aturan auditd generik untuk host ini. Hanya path yang
// ada yang dipantau (auditctl menolak watch ke folder yang tidak ada). Nama key
// sama dengan config.DefaultAuditKeys sehingga severity langsung terpetakan.
func RenderAuditRules(cfg config.Config, exists func(string) bool, uidOf func(string) (string, bool)) string {
	var b strings.Builder
	w := func(path, perm, key string) {
		if exists(path) {
			fmt.Fprintf(&b, "-w %s -p %s -k %s\n", path, perm, key)
		}
	}
	b.WriteString("## Aturan audit Sentinel Guard (dibuat oleh sentinel init). Ringan: hanya perubahan dan eksekusi.\n")
	b.WriteString("## Di daftar exit, aturan yang cocok PERTAMA menentukan key: aturan spesifik ditulis lebih dulu.\n\n")

	b.WriteString("## Akun, sudo, PAM, SSH\n")
	for _, p := range []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"} {
		w(p, "wa", "identity")
	}
	w("/etc/sudoers", "wa", "sudoers")
	w("/etc/sudoers.d", "wa", "sudoers")
	w("/etc/pam.d", "wa", "pam")
	w("/etc/security", "wa", "pam")
	w("/etc/ssh/sshd_config", "wa", "sshd_config")
	w("/etc/ssh/sshd_config.d", "wa", "sshd_config")
	w("/root/.ssh", "wa", "ssh_keys")
	homes, _ := filepath.Glob("/home/*/.ssh")
	for _, h := range homes {
		w(h, "wa", "ssh_keys")
	}
	w("/var/www/.ssh", "wa", "ssh_keys")

	b.WriteString("\n## Persistensi\n")
	for _, p := range []string{"/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron"} {
		w(p, "wa", "cron")
	}
	w("/etc/systemd/system", "wa", "systemd")
	w("/lib/systemd/system", "wa", "systemd")
	w("/etc/supervisor", "wa", "supervisor")
	w("/etc/ld.so.preload", "wa", "ld_preload")
	w("/etc/ld.so.conf", "wa", "ld_preload")
	w("/etc/ld.so.conf.d", "wa", "ld_preload")
	w("/etc/rc.local", "wa", "init")
	for _, p := range []string{"/etc/profile", "/etc/profile.d", "/etc/bash.bashrc", "/root/.bashrc", "/root/.profile"} {
		w(p, "wa", "shell_profile")
	}
	w("/etc/hosts", "wa", "hosts")

	b.WriteString("\n## Konfigurasi layanan\n")
	w("/etc/nginx", "wa", "nginx_conf")
	w("/etc/apache2", "wa", "apache_conf")
	w("/etc/httpd", "wa", "apache_conf")
	phpDirs, _ := filepath.Glob("/etc/php/*/fpm")
	for _, p := range phpDirs {
		w(p, "wa", "php_conf")
	}
	w("/etc/docker", "wa", "docker_conf")
	w("/etc/ufw", "wa", "firewall")
	w("/etc/fail2ban", "wa", "firewall")
	w("/etc/crowdsec", "wa", "crowdsec_conf")
	w("/etc/audit", "wa", "audit_conf")
	w("/etc/sentinel-guard", "wa", "audit_conf")
	w("/sbin/auditctl", "x", "audit_tools")
	w("/sbin/auditd", "x", "audit_tools")

	b.WriteString("\n## Secret aplikasi (.env)\n")
	for _, watch := range cfg.Collectors.Persistence.Watch {
		if !strings.HasSuffix(watch.Glob, "/.env") {
			continue
		}
		matches, _ := filepath.Glob(watch.Glob)
		for _, m := range matches {
			w(m, "wa", "app_env")
		}
	}

	b.WriteString("\n## Eksekusi: dari folder sementara, alat jaringan, modul kernel\n")
	for _, d := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		if exists(d) {
			fmt.Fprintf(&b, "-a always,exit -F dir=%s -F perm=x -k tmp_exec\n", d)
		}
	}
	for _, p := range []string{"/usr/bin/wget", "/usr/bin/curl", "/usr/bin/nc", "/usr/bin/ncat", "/usr/bin/netcat", "/usr/bin/socat", "/usr/bin/ssh", "/usr/bin/scp"} {
		w(p, "x", "net_tool")
	}
	w("/usr/bin/docker", "x", "docker_cli")
	for _, p := range []string{"/usr/sbin/insmod", "/usr/sbin/modprobe", "/usr/sbin/rmmod"} {
		w(p, "x", "kernel_modules")
	}
	b.WriteString("## Proses milik user aplikasi web (dinilai per perintah oleh sentinel)\n")
	for _, user := range cfg.Collectors.Process.WatchUsers {
		if uid, ok := uidOf(user); ok {
			fmt.Fprintf(&b, "-a always,exit -F arch=b64 -S execve -F uid=%s -k web_exec\n", uid)
			fmt.Fprintf(&b, "-a always,exit -F arch=b32 -S execve -F uid=%s -k web_exec\n", uid)
		}
	}

	b.WriteString("\n## Eskalasi hak akses dan perusakan log\n")
	b.WriteString("-a always,exit -F arch=b64 -S chmod,fchmod -F a1&06000 -k setuid_chmod\n")
	b.WriteString("-a always,exit -F arch=b64 -S fchmodat -F a2&06000 -k setuid_chmod\n")
	for _, user := range cfg.Collectors.Process.WatchUsers {
		if uid, ok := uidOf(user); ok {
			fmt.Fprintf(&b, "-a always,exit -F arch=b64 -S setuid,setgid,setreuid,setregid -F uid=%s -F exe!=/usr/sbin/cron -k web_setuid\n", uid)
		}
	}
	b.WriteString("-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel_modules\n")
	b.WriteString("-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat,truncate -F dir=/var/log -F auid!=unset -k log_tamper\n")
	return b.String()
}

// ExistingAuditKeys mengembalikan key yang sudah dipakai di aturan audit lain,
// supaya init tidak memasang aturan ganda di host yang sudah punya aturan sendiri.
func ExistingAuditKeys(dir string) map[string]string {
	out := map[string]string{}
	files, _ := filepath.Glob(filepath.Join(dir, "*.rules"))
	for _, file := range files {
		if filepath.Base(file) == filepath.Base(AuditRulesPath) {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") {
				continue
			}
			if i := strings.Index(line, "-k "); i >= 0 {
				if fields := strings.Fields(line[i+3:]); len(fields) > 0 {
					out[fields[0]] = filepath.Base(file)
				}
			}
		}
	}
	return out
}

// CreateCrowdSecBouncer membuat key bouncer baca-saja lewat cscli. Key tidak
// pernah dicetak; nama bouncer dikembalikan untuk ditampilkan.
func CreateCrowdSecBouncer(ctx context.Context, host string) (name, key string, err error) {
	cscli, err := exec.LookPath("cscli")
	if err != nil {
		return "", "", errors.New("cscli tidak ditemukan: CrowdSec belum terpasang")
	}
	for _, n := range []string{"sentinel-guard", fmt.Sprintf("sentinel-guard-%s-%d", host, time.Now().Unix())} {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		var out, stderr bytes.Buffer
		cmd := exec.CommandContext(cctx, cscli, "bouncers", "add", n, "-o", "raw")
		cmd.Stdout, cmd.Stderr = &out, &stderr
		err = cmd.Run()
		cancel()
		if err == nil {
			key = strings.TrimSpace(out.String())
			if key == "" || strings.ContainsAny(key, " \n") {
				return "", "", errors.New("cscli tidak mengembalikan key yang valid")
			}
			return n, key, nil
		}
		if !strings.Contains(strings.ToLower(stderr.String()), "exist") {
			return "", "", fmt.Errorf("cscli bouncers add gagal: %s", config.Clip(strings.TrimSpace(stderr.String()), 200))
		}
	}
	return "", "", errors.New("cscli bouncers add gagal: nama bouncer sudah dipakai")
}
