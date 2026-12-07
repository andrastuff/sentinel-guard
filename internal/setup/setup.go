// Package setup membantu pemasangan: membuat sentinel.env dari hasil deteksi,
// mendaftar key SSH yang ada di host, dan membuat aturan auditd generik.
// Semua fungsi di sini dipanggil dari perintah sentinel init/keys, bukan dari agen.
package setup

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/collector"
	"github.com/andrastuff/sentinel-guard/internal/config"
)

// RenderEnv membuat isi sentinel.env: semua variabel dengan penjelasan,
// nilai hasil deteksi, dan rahasia dibiarkan kosong kecuali diberikan values.
func RenderEnv(cfg config.Config, values map[string]string, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Konfigurasi Sentinel Guard. Dibuat oleh \"sentinel init\" %s.\n", now.Format("2006-01-02 15:04"))
	b.WriteString("# File ini berisi rahasia: izin 600, jangan di-commit. Ubah lalu: systemctl restart sentinel-guard\n")
	b.WriteString("# Periksa dengan: sentinel doctor\n#\n")
	fmt.Fprintf(&b, "# Terdeteksi di host ini:\n#   profil : %s\n#   sumber : %s\n#   user web: %s\n",
		strings.Join(cfg.Profiles, ","), strings.Join(cfg.Sources, ","), orDash(cfg.Collectors.Process.WatchUsers))
	if n := len(globMatches(cfg.Collectors.WebLog.Globs)); n > 0 {
		fmt.Fprintf(&b, "#   log web: %d file\n", n)
	}
	group := ""
	for _, k := range config.Keys {
		if k.Group != group {
			group = k.Group
			fmt.Fprintf(&b, "\n# ===== %s\n", group)
		}
		if k.Help != "" {
			for _, line := range wrap(k.Help, 96) {
				fmt.Fprintf(&b, "# %s\n", line)
			}
		}
		v, ok := values[k.Name]
		if !ok {
			v = k.Default
		}
		fmt.Fprintf(&b, "%s=%s\n", k.Name, quote(v))
	}
	return b.String()
}

// WriteFileAtomic menulis file dengan izin tertentu lewat file sementara.
// Bila file sudah ada dan backup true, salinan lama disimpan sebagai .bak.
func WriteFileAtomic(path string, data []byte, perm os.FileMode, backup bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if backup {
		if old, err := os.ReadFile(path); err == nil {
			if err := os.WriteFile(path+".bak", old, perm); err != nil {
				return err
			}
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// HostKey adalah satu key di authorized_keys host.
type HostKey struct {
	Fingerprint, Comment, File string
	Known                      bool
	Label                      string // label di known_keys bila sudah dikenal
}

// AuthorizedKeyFiles mengembalikan authorized_keys milik root dan semua user.
func AuthorizedKeyFiles() []string {
	var out []string
	for _, g := range []string{"/root/.ssh/authorized_keys*", "/home/*/.ssh/authorized_keys*", "/var/www/.ssh/authorized_keys*"} {
		m, _ := filepath.Glob(g)
		out = append(out, m...)
	}
	sort.Strings(out)
	return out
}

// ListHostKeys membaca semua key di files dan menandai yang sudah dikenal.
func ListHostKeys(files []string, known collector.KnownKeys) []HostKey {
	var out []HostKey
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		s := bufio.NewScanner(fh)
		s.Buffer(make([]byte, 0, 16*1024), 64*1024)
		for s.Scan() {
			line := strings.TrimSpace(s.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fp, comment, ok := collector.FingerprintAuthorizedKey(line)
			if !ok {
				continue
			}
			label, isKnown := known[fp]
			out = append(out, HostKey{Fingerprint: fp, Comment: comment, File: f, Known: isKnown, Label: label})
		}
		fh.Close()
	}
	return out
}

// KeyOwner menebak nama akun dari path authorized_keys.
func KeyOwner(file string) string {
	parts := strings.Split(filepath.ToSlash(file), "/")
	for i, p := range parts {
		if p == ".ssh" && i > 0 {
			return parts[i-1]
		}
	}
	return "?"
}

// RenderKnownKeys membuat known_keys.txt baru. Semua key yang ditemukan ditulis
// sebagai KOMENTAR: pengguna harus menghapus "# " di depan key yang memang milik
// tim. Key yang sudah ada di host bisa saja ditanam penyerang.
func RenderKnownKeys(keys []HostKey) string {
	var b strings.Builder
	b.WriteString("# Key SSH tim yang sah: \"SHA256:<fingerprint> <label>\", satu per baris.\n")
	b.WriteString("# Login atau authorized_keys dengan key di luar daftar ini = alert critical.\n")
	b.WriteString("#\n# Key di bawah DITEMUKAN di host. Periksa satu per satu dengan pemiliknya,\n")
	b.WriteString("# lalu hapus tanda \"# \" di depan key yang sah. Bisa juga: sentinel keys trust <fingerprint>\n\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "# %s %s (akun %s)\n", k.Fingerprint, labelFor(k), KeyOwner(k.File))
	}
	return b.String()
}

// AppendKnownKey menambahkan satu key ke known_keys.txt.
func AppendKnownKey(path string, k HostKey) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "%s %s (akun %s)\n", k.Fingerprint, labelFor(k), KeyOwner(k.File))
	return err
}

func labelFor(k HostKey) string {
	label := strings.ReplaceAll(strings.TrimSpace(k.Comment), " ", "_")
	if label == "" {
		label = "tanpa-komentar"
	}
	return label
}

func globMatches(globs []string) []string {
	var out []string
	for _, g := range globs {
		m, _ := filepath.Glob(g)
		out = append(out, m...)
	}
	return out
}

func quote(v string) string {
	if strings.ContainsAny(v, " #\"'") {
		return "\"" + strings.ReplaceAll(v, "\"", "") + "\""
	}
	return v
}

func orDash(list []string) string {
	if len(list) == 0 {
		return "-"
	}
	return strings.Join(list, ",")
}

func wrap(s string, width int) []string {
	var lines []string
	var cur strings.Builder
	for _, w := range strings.Fields(s) {
		if cur.Len() > 0 && cur.Len()+1+len(w) > width {
			lines = append(lines, cur.String())
			cur.Reset()
		}
		if cur.Len() > 0 {
			cur.WriteByte(' ')
		}
		cur.WriteString(w)
	}
	if cur.Len() > 0 {
		lines = append(lines, cur.String())
	}
	return lines
}
