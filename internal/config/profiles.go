package config

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Host adalah pandangan konfigurasi terhadap sistem berkas untuk deteksi
// otomatis. Root kosong = sistem nyata; test memakai folder sementara.
type Host struct {
	Root     string
	Hostname func() (string, error)
	Addrs    func() ([]string, error)
	HasCmd   func(string) bool
}

// RealHost membaca sistem yang sedang berjalan.
func RealHost() Host {
	return Host{
		Hostname: os.Hostname,
		Addrs:    interfaceIPs,
		HasCmd:   func(name string) bool { _, err := exec.LookPath(name); return err == nil },
	}
}

func (h Host) path(p string) string {
	if h.Root == "" || h.Root == "/" {
		return p
	}
	return filepath.Join(h.Root, filepath.FromSlash(p))
}

func (h Host) exists(p string) bool {
	_, err := os.Stat(h.path(p))
	return err == nil
}

// glob mengembalikan path host (tanpa prefiks Root) yang cocok.
func (h Host) glob(patterns ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range patterns {
		matches, _ := filepath.Glob(h.path(p))
		for _, m := range matches {
			if h.Root != "" && h.Root != "/" {
				rel, err := filepath.Rel(h.Root, m)
				if err != nil {
					continue
				}
				m = "/" + filepath.ToSlash(rel)
			}
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (h Host) any(patterns ...string) bool { return len(h.glob(patterns...)) > 0 }

func (h Host) hasCmd(name string) bool {
	if h.HasCmd != nil {
		return h.HasCmd(name)
	}
	if h.Root != "" && h.Root != "/" {
		return h.exists("/usr/bin/"+name) || h.exists("/bin/"+name)
	}
	_, err := exec.LookPath(name)
	return err == nil
}

func (h Host) readFile(p string) ([]byte, error) { return os.ReadFile(h.path(p)) }

func interfaceIPs() ([]string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			out = append(out, ipnet.IP.String())
		}
	}
	return appendCloudPublicIPsIfNAT(out, func() []string {
		return detectCloudPublicIPs(context.Background(), defaultCloudMetadataEndpoints(), 300*time.Millisecond)
	}), nil
}

type cloudMetaEndpoint struct {
	url          string
	imdsTokenURL string
	headerKey    string
	headerVal    string
}

func defaultCloudMetadataEndpoints() []cloudMetaEndpoint {
	return []cloudMetaEndpoint{
		// Alibaba Cloud ECS EIP
		{url: "http://100.100.100.200/latest/meta-data/eipv4"},
		// AWS EC2 (IMDSv2 dengan fallback IMDSv1) & OpenStack
		{url: "http://169.254.169.254/latest/meta-data/public-ipv4", imdsTokenURL: "http://169.254.169.254/latest/api/token"},
		// DigitalOcean
		{url: "http://169.254.169.254/metadata/v1/interfaces/public/0/ipv4/address"},
		// Google Cloud Platform
		{
			url:       "http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip",
			headerKey: "Metadata-Flavor",
			headerVal: "Google",
		},
	}
}

func isPublicIP(ip net.IP) bool {
	return ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast()
}

// appendCloudPublicIPsIfNAT menambahkan IP publik hasil deteksi metadata hanya jika
// belum ada satu pun IP publik di interface jaringan lokal (host di belakang NAT cloud).
func appendCloudPublicIPsIfNAT(local []string, detect func() []string) []string {
	seen := make(map[string]bool, len(local))
	hasPublic := false
	for _, s := range local {
		seen[s] = true
		if isPublicIP(net.ParseIP(strings.TrimSpace(s))) {
			hasPublic = true
		}
	}
	if hasPublic || detect == nil {
		return local
	}
	for _, pub := range detect() {
		if !seen[pub] {
			seen[pub] = true
			local = append(local, pub)
		}
	}
	return local
}

func detectCloudPublicIPs(ctx context.Context, endpoints []cloudMetaEndpoint, timeout time.Duration) []string {
	if len(endpoints) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout: timeout,
			}).DialContext,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var (
		mu   sync.Mutex
		seen = map[string]bool{}
		out  []string
		wg   sync.WaitGroup
	)
	for _, ep := range endpoints {
		wg.Add(1)
		go func(ep cloudMetaEndpoint) {
			defer wg.Done()
			ip := fetchMetadataPublicIP(ctx, client, ep)
			if ip == "" {
				return
			}
			mu.Lock()
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
			mu.Unlock()
		}(ep)
	}
	wg.Wait()
	sort.Strings(out)
	return out
}

func fetchMetadataPublicIP(ctx context.Context, client *http.Client, ep cloudMetaEndpoint) string {
	var imdsToken string
	if ep.imdsTokenURL != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, ep.imdsTokenURL, nil)
		if err == nil {
			req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
			if resp, err := client.Do(req); err == nil {
				if resp.StatusCode == http.StatusOK {
					if b, err := io.ReadAll(io.LimitReader(resp.Body, 256)); err == nil {
						imdsToken = strings.TrimSpace(string(b))
					}
				}
				resp.Body.Close()
			}
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.url, nil)
	if err != nil {
		return ""
	}
	if imdsToken != "" {
		req.Header.Set("X-aws-ec2-metadata-token", imdsToken)
	}
	if ep.headerKey != "" {
		req.Header.Set(ep.headerKey, ep.headerVal)
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return ""
	}
	ip := net.ParseIP(strings.TrimSpace(string(b)))
	if !isPublicIP(ip) {
		return ""
	}
	return ip.String()
}

// Profile menambah pola pemantauan untuk satu jenis stack.
type Profile struct {
	Name        string
	Detect      []string // glob; cocok satu = profil terdeteksi
	Watch       []Watch
	WebUsers    []string // kandidat nama user aplikasi web
	ExecAllow   []string // wildcard baris perintah yang wajar untuk user web
	WebLogGlobs []string
	Sensitive   []string // regex path sensitif tambahan
	PHPExec     bool     // aktifkan web.php_exec
	// apps menambah pola per folder aplikasi yang ditemukan (mis. Laravel).
	apps func(h Host, cfg *Config)
}

// ProfileNames berurutan untuk tampilan dan dokumentasi.
var ProfileNames = []string{"linux", "nginx", "apache", "php", "laravel", "node", "python", "java", "docker"}

var profiles = map[string]Profile{
	"linux": {Name: "linux"},
	"nginx": {
		Name:   "nginx",
		Detect: []string{"/etc/nginx/nginx.conf", "/usr/sbin/nginx"},
		Watch: []Watch{
			{Glob: "/etc/nginx/nginx.conf", Severity: "warn"},
			{Glob: "/etc/nginx/conf.d/*", Severity: "warn"},
			{Glob: "/etc/nginx/sites-enabled/*", Severity: "warn"},
		},
		WebUsers:    []string{"www-data", "nginx", "http"},
		ExecAllow:   []string{"nginx*"},
		WebLogGlobs: []string{"/var/log/nginx/*access*.log"},
	},
	"apache": {
		Name:   "apache",
		Detect: []string{"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf"},
		Watch: []Watch{
			{Glob: "/etc/apache2/apache2.conf", Severity: "warn"},
			{Glob: "/etc/apache2/sites-enabled/*", Severity: "warn"},
			{Glob: "/etc/httpd/conf/httpd.conf", Severity: "warn"},
			{Glob: "/etc/httpd/conf.d/*", Severity: "warn"},
		},
		WebUsers:    []string{"www-data", "apache", "http"},
		ExecAllow:   []string{"/usr/sbin/apache2*", "apache2*", "/usr/sbin/httpd*", "httpd*"},
		WebLogGlobs: []string{"/var/log/apache2/*access*.log", "/var/log/httpd/*access_log"},
	},
	"php": {
		Name:   "php",
		Detect: []string{"/etc/php/*/fpm", "/etc/php-fpm.d", "/etc/php-fpm.conf"},
		Watch: []Watch{
			{Glob: "/etc/php/*/fpm/pool.d/*", Severity: "warn"},
			{Glob: "/etc/php/*/fpm/php.ini", Severity: "warn"},
			{Glob: "/etc/php-fpm.d/*", Severity: "warn"},
		},
		WebUsers:  []string{"www-data", "apache", "nginx"},
		ExecAllow: []string{"php-fpm*"},
		PHPExec:   true,
	},
	"laravel": {
		Name:      "laravel",
		Detect:    laravelArtisan,
		WebUsers:  []string{"www-data"},
		ExecAllow: []string{
			"*php* *artisan *",
			"*php*' 'artisan' *",
			"*sh -c *artisan *",
			"*sh -c *php*' 'artisan' *",
			"stty",
			"stty -a",
			"sh -c stty",
			"sh -c stty 2> /dev/null",
			"sh -c stty 2>/dev/null",
			"sh -c stty -a",
			"sh -c stty -a 2> /dev/null",
			"sh -c stty -a 2>/dev/null",
			"*/sh -c stty",
			"*/sh -c stty 2> /dev/null",
			"*/sh -c stty 2>/dev/null",
			"*/sh -c stty -a",
			"*/sh -c stty -a 2> /dev/null",
			"*/sh -c stty -a 2>/dev/null",
			"*/dash -c stty",
			"*/dash -c stty 2> /dev/null",
			"*/dash -c stty 2>/dev/null",
			"*php* *vendor/bin/*",
		},
		Sensitive: []string{`^/_ignition/execute-solution`, `^/storage/framework/sessions/`, `^/storage/logs/`},
		apps: func(h Host, cfg *Config) {
			for _, artisan := range h.glob(laravelArtisan...) {
				dir := filepath.ToSlash(filepath.Dir(artisan))
				cfg.Collectors.Persistence.Watch = append(cfg.Collectors.Persistence.Watch,
					Watch{Glob: dir + "/bootstrap/cache/*.php", Severity: "warn", ScanIOC: true},
					Watch{Glob: dir + "/public/*.php", Severity: "critical", ScanIOC: true},
					Watch{Glob: dir + "/.env", Severity: "warn"},
				)
				cfg.Collectors.AppLog.Globs = append(cfg.Collectors.AppLog.Globs, dir+"/storage/logs/laravel*.log")
			}
		},
	},
	"node": {
		Name:      "node",
		Detect:    []string{"/usr/bin/node", "/usr/local/bin/node"},
		WebUsers:  []string{"node", "nodejs"},
		ExecAllow: []string{"node *", "*/node *", "npm *", "PM2*", "pm2*"},
	},
	"python": {
		Name:      "python",
		Detect:    []string{"/usr/bin/gunicorn", "/usr/local/bin/gunicorn", "/usr/bin/uwsgi", "/usr/local/bin/uwsgi"},
		ExecAllow: []string{"*gunicorn*", "*uwsgi*", "*celery*"},
	},
	"java": {
		Name:      "java",
		Detect:    []string{"/usr/bin/java", "/opt/tomcat*", "/usr/share/tomcat*"},
		WebUsers:  []string{"tomcat"},
		ExecAllow: []string{"*java *"},
		Sensitive: []string{`^/actuator/(env|heapdump|jolokia|gateway)`},
	},
	"docker": {
		Name:   "docker",
		Detect: []string{"/var/run/docker.sock", "/etc/docker"},
		Watch:  []Watch{{Glob: "/etc/docker/daemon.json", Severity: "warn"}},
	},
}

var laravelArtisan = []string{"/var/www/*/artisan", "/var/www/*/*/artisan", "/srv/*/artisan", "/srv/*/*/artisan"}

// DetectProfiles mengembalikan profil yang ditemukan di host (linux selalu ada).
func DetectProfiles(h Host) []string {
	out := []string{"linux"}
	for _, name := range ProfileNames[1:] {
		if h.any(profiles[name].Detect...) {
			out = append(out, name)
		}
	}
	return out
}

// ApplyProfiles menambahkan pola profil ke konfigurasi.
func ApplyProfiles(cfg *Config, h Host, names ...string) {
	c := &cfg.Collectors
	for _, name := range names {
		p, ok := profiles[name]
		if !ok {
			continue
		}
		c.Persistence.Watch = append(c.Persistence.Watch, p.Watch...)
		c.Process.Allow = append(c.Process.Allow, wildcardsToRegexps(p.ExecAllow)...)
		c.WebLog.Globs = append(c.WebLog.Globs, p.WebLogGlobs...)
		c.WebLog.SensitiveOK = append(c.WebLog.SensitiveOK, p.Sensitive...)
		if p.PHPExec {
			c.WebLog.PHPExec = true
		}
		c.webUserCandidates = append(c.webUserCandidates, p.WebUsers...)
		if p.apps != nil {
			p.apps(h, cfg)
		}
	}
}

// existingUsers mengembalikan kandidat yang benar-benar ada di /etc/passwd.
func existingUsers(h Host, candidates []string) []string {
	data, err := h.readFile("/etc/passwd")
	if err != nil {
		return nil
	}
	have := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		if name, _, ok := strings.Cut(line, ":"); ok {
			have[name] = true
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range candidates {
		if have[c] && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}
