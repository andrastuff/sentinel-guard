package config

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

// RuleInfo menjelaskan satu aturan deteksi untuk rules.conf.
type RuleInfo struct {
	ID, Group, Help string
	Severity        string // critical | warn | info | auto (ditentukan sumbernya per kejadian)
	Realtime        bool   // dikirim saat itu juga di mode apa pun
}

// Catalog adalah daftar aturan bawaan. Aturan audit.<key> ditambahkan dari
// DefaultAuditKeys saat rules.conf dibuat.
var Catalog = []RuleInfo{
	{ID: "ssh.login.unknown_key", Group: "SSH", Severity: "critical", Help: "Login SSH dengan key di luar daftar tim"},
	{ID: "ssh.login.password", Group: "SSH", Severity: "critical", Help: "Login SSH memakai password, bukan key"},
	{ID: "ssh.login.loopback", Group: "SSH", Severity: "critical", Help: "Login SSH dari localhost (tanda naik dari webshell ke root)"},
	{ID: "ssh.login.known", Group: "SSH", Severity: "info", Realtime: true, Help: "Login SSH dengan key tim (login pertama per user/IP langsung dikirim, pengulangan masuk ringkasan)"},
	{ID: "persistence.ssh_key_unknown", Group: "SSH", Severity: "critical", Help: "Key baru di authorized_keys yang tidak ada di daftar tim"},

	{ID: "persistence.ioc", Group: "File penting", Severity: "critical", Help: "Isi file cocok dengan pola backdoor/webshell"},
	{ID: "persistence.added", Group: "File penting", Severity: "auto", Help: "File penting baru muncul (tingkat sesuai jenis file)"},
	{ID: "persistence.modified", Group: "File penting", Severity: "auto", Help: "File penting berubah: sshd, sudoers, cron, systemd, .env, kode aplikasi, dll."},
	{ID: "persistence.removed", Group: "File penting", Severity: "auto", Help: "File penting dihapus"},
	{ID: "persistence.baseline", Group: "File penting", Severity: "info", Help: "Catatan awal daftar file penting"},

	{ID: "process.tmp_exec", Group: "Proses dan jaringan", Severity: "critical", Help: "Program berjalan dari /tmp, /var/tmp, atau /dev/shm"},
	{ID: "process.tmp_setuid", Group: "Proses dan jaringan", Severity: "critical", Help: "File setuid di folder sementara (jalan pintas ke root)"},
	{ID: "process.unexpected_user", Group: "Proses dan jaringan", Severity: "auto", Help: "User web menjalankan program di luar daftar izin (shell/alat jaringan = critical)"},
	{ID: "network.listen_new", Group: "Proses dan jaringan", Severity: "warn", Help: "Port baru mulai menerima koneksi"},

	{ID: "web.ioc_hit", Group: "Web dan aplikasi", Severity: "critical", Help: "Webshell atau path penanda penyerang dijawab sukses"},
	{ID: "web.php_exec", Group: "Web dan aplikasi", Severity: "critical", Help: "File .php selain index.php dijalankan"},
	{ID: "web.sensitive_ok", Group: "Web dan aplikasi", Severity: "auto", Help: "File rahasia (.env, .git, bucket, admin storage) berhasil diakses dari luar"},
	{ID: "web.admin_action", Group: "Web dan aplikasi", Severity: "auto", Realtime: true, Help: "Aksi admin: buat admin, reset password, ubah role"},
	{ID: "web.id_enum", Group: "Web dan aplikasi", Severity: "auto", Help: "Satu IP mengunduh banyak data ber-ID (enumerasi)"},
	{ID: "web.scan", Group: "Web dan aplikasi", Severity: "auto", Help: "Satu IP mengirim request sangat banyak (pemindaian)"},
	{ID: "web.catch_all", Group: "Web dan aplikasi", Severity: "warn", Help: "Banyak path .php dijawab sama (aplikasi SPA/fallback)"},
	{ID: "web.ioc_blocked", Group: "Web dan aplikasi", Severity: "info", Help: "Percobaan ke path webshell yang sudah diblokir"},
	{ID: "applog.rce_signature", Group: "Web dan aplikasi", Severity: "critical", Help: "Log aplikasi menunjukkan eksekusi perintah (RCE)"},
	{ID: "applog.decrypt_burst", Group: "Web dan aplikasi", Severity: "warn", Help: "Lonjakan cookie/token palsu"},

	{ID: "audit.web_exec", Group: "auditd", Severity: "auto", Help: "User web menjalankan program (shell dari request web = critical)"},
	{ID: "audit.overflow", Group: "auditd", Severity: "warn", Help: "Terlalu banyak kejadian audit dalam satu putaran"},

	{ID: "crowdsec.decision_exploit", Group: "CrowdSec", Severity: "critical", Help: "CrowdSec memblokir IP yang mencoba exploit/CVE/webshell"},
	{ID: "crowdsec.decision", Group: "CrowdSec", Severity: "warn", Help: "CrowdSec memblokir IP (brute force, pemindaian, dll.)"},
	{ID: "crowdsec.decision_manual", Group: "CrowdSec", Severity: "info", Help: "Blokir manual lewat cscli/console"},
	{ID: "crowdsec.overflow", Group: "CrowdSec", Severity: "warn", Help: "Terlalu banyak keputusan CrowdSec dalam satu putaran"},

	{ID: "service.vault_sealed", Group: "Layanan", Severity: "critical", Help: "Vault tersegel: aplikasi tidak bisa membaca secret"},
	{ID: "service.vault_unreachable", Group: "Layanan", Severity: "warn", Help: "Vault tidak menjawab"},
	{ID: "service.vault_recovered", Group: "Layanan", Severity: "warn", Help: "Vault kembali normal"},
}

var auditKeyHelp = map[string]string{
	"ssh_keys": "authorized_keys atau folder .ssh diubah", "sshd_config": "Konfigurasi SSH server diubah",
	"identity": "User/grup/password sistem diubah", "sudoers": "Hak sudo diubah", "pam": "Konfigurasi login (PAM) diubah",
	"ld_preload": "Library dipaksa dimuat ke semua program (rootkit)", "init": "Skrip startup diubah",
	"tmp_exec": "Program dijalankan dari folder sementara", "setuid_chmod": "File diberi hak setuid",
	"www_setuid": "User web mencoba ganti identitas", "web_setuid": "User web mencoba ganti identitas",
	"kernel_modules": "Modul kernel dimuat atau dilepas", "log_tamper": "Log sistem dihapus/diubah",
	"audit_conf": "Aturan audit atau konfigurasi Sentinel diubah", "audit_tools": "Alat audit dijalankan (yang hanya melihat status = info)",
	"cron": "Jadwal cron diubah", "systemd": "Service systemd diubah", "supervisor": "Konfigurasi supervisor diubah",
	"shell_profile": "Profil shell (bashrc/profile) diubah", "hosts": "/etc/hosts diubah", "app_env": "File .env aplikasi diubah",
	"nginx_conf": "Konfigurasi nginx diubah", "apache_conf": "Konfigurasi apache diubah", "php_conf": "Konfigurasi PHP diubah",
	"firewall": "Konfigurasi firewall diubah", "docker_conf": "Konfigurasi Docker diubah", "crowdsec_conf": "Konfigurasi CrowdSec diubah",
	"app_code": "Kode aplikasi diubah", "app_bootstrap": "Cache bootstrap aplikasi diubah",
	"net_tool": "Alat jaringan (curl, wget, nc, ssh) dijalankan", "docker_cli": "Perintah docker dijalankan",
	"ptrace": "Proses lain dibaca/dikendalikan (ptrace)", "app_public": "Folder publik aplikasi diubah", "app_storage": "Folder storage aplikasi diubah",
}

// FullCatalog mengembalikan Catalog ditambah aturan audit.<key> bawaan.
func FullCatalog() []RuleInfo {
	out := append([]RuleInfo{}, Catalog...)
	keys := DefaultAuditKeys()
	names := make([]string, 0, len(keys))
	for k, sev := range keys {
		if severities[sev] {
			names = append(names, k)
		}
	}
	rank := map[string]int{"critical": 0, "warn": 1, "info": 2}
	sort.Slice(names, func(i, j int) bool {
		a, b := keys[names[i]], keys[names[j]]
		if a != b {
			return rank[a] < rank[b]
		}
		return names[i] < names[j]
	})
	for _, k := range names {
		help := auditKeyHelp[k]
		if help == "" {
			help = "Kejadian audit dengan key " + k
		}
		out = append(out, RuleInfo{ID: "audit." + k, Group: "auditd", Severity: keys[k], Help: help})
	}
	return out
}

// RuleSetting adalah pilihan pengguna untuk satu aturan di rules.conf.
type RuleSetting struct {
	Severity string
	Realtime bool
	Off      bool
}

var (
	ruleLine    = regexp.MustCompile(`^(#\s*)?([a-z0-9_]+(?:\.[a-z0-9_]+)+)\s+(critical|warn|info|auto)(\s+realtime)?\s*$`)
	ruleLineAny = regexp.MustCompile(`^[a-z0-9_]+(?:\.[a-z0-9_]+)+\s`)
)

// ParseRules membaca rules.conf. Baris "#aturan tingkat" = aturan dimatikan.
func ParseRules(path string) (map[string]RuleSetting, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]RuleSetting{}
	s := bufio.NewScanner(f)
	n := 0
	for s.Scan() {
		n++
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		m := ruleLine.FindStringSubmatch(line)
		if m == nil {
			if !strings.HasPrefix(line, "#") && ruleLineAny.MatchString(line+" ") {
				return nil, fmt.Errorf("%s baris %d: format harus  <aturan> <critical|warn|info|auto> [realtime]", path, n)
			}
			if !strings.HasPrefix(line, "#") {
				return nil, fmt.Errorf("%s baris %d tidak dikenal: %s", path, n, Clip(line, 60))
			}
			continue // komentar penjelasan
		}
		out[m[2]] = RuleSetting{Severity: m[3], Realtime: m[4] != "", Off: m[1] != ""}
	}
	return out, s.Err()
}

// RenderRules membuat rules.conf: semua aturan bawaan dengan penjelasan,
// mempertahankan pilihan yang sudah ada (keep) dan aturan tambahan pengguna.
func RenderRules(keep map[string]RuleSetting) string {
	var b strings.Builder
	b.WriteString("# Daftar aturan Sentinel Guard. Satu aturan per baris:\n#\n")
	b.WriteString("#     <aturan>  <tingkat>  [realtime]\n#\n")
	b.WriteString("#   tingkat  : critical | warn | info | auto (auto = ditentukan sumbernya per kejadian)\n")
	b.WriteString("#   realtime : dikirim saat itu juga di mode apa pun (critical selalu realtime)\n")
	b.WriteString("#   matikan  : beri # di awal baris, mis.  #web.scan  auto\n#\n")
	b.WriteString("# Setelah mengubah: systemctl restart sentinel-guard\n")
	written := map[string]bool{}
	group := ""
	for _, r := range FullCatalog() {
		if r.Group != group {
			group = r.Group
			fmt.Fprintf(&b, "\n# ===== %s\n", group)
		}
		set := RuleSetting{Severity: r.Severity, Realtime: r.Realtime}
		if k, ok := keep[r.ID]; ok {
			set = k
		}
		fmt.Fprintf(&b, "# %s\n%s\n", r.Help, ruleText(r.ID, set))
		written[r.ID] = true
	}
	var extra []string
	for id := range keep {
		if !written[id] {
			extra = append(extra, id)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		b.WriteString("\n# ===== Aturan tambahan\n")
		for _, id := range extra {
			b.WriteString(ruleText(id, keep[id]) + "\n")
		}
	}
	return b.String()
}

func ruleText(id string, s RuleSetting) string {
	line := fmt.Sprintf("%-32s %s", id, s.Severity)
	if s.Realtime {
		line += "  realtime"
	}
	if s.Off {
		line = "#" + line
	}
	return line
}

// applyRules menerapkan rules.conf (atau bawaan katalog bila file tidak ada).
// Tingkat yang sama dengan bawaan tidak dijadikan override, supaya penurunan
// otomatis oleh sumber (mis. akses dari IP internal) tetap berlaku.
func applyRules(rules *Rules, file map[string]RuleSetting) {
	catalog := map[string]RuleInfo{}
	for _, r := range FullCatalog() {
		catalog[r.ID] = r
		if r.Realtime {
			rules.Realtime[r.ID] = true
		}
	}
	for id, s := range file {
		def, known := catalog[id]
		rules.Realtime[id] = s.Realtime
		switch {
		case s.Off:
			rules.Severity[id] = "off"
		case s.Severity == "auto" || (known && s.Severity == def.Severity):
		default:
			rules.Severity[id] = s.Severity
		}
	}
}

// CatalogRule mengembalikan definisi aturan bawaan.
func CatalogRule(id string) (RuleInfo, bool) {
	for _, r := range FullCatalog() {
		if r.ID == id {
			return r, true
		}
	}
	return RuleInfo{}, false
}
