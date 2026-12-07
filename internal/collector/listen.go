package collector

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/event"
)

// Listen mendeteksi port TCP listen baru dibanding baseline.
type Listen struct {
	ProcRoot string
	Interval time.Duration
}

type listenState struct {
	Init  bool     `json:"init"`
	Ports []string `json:"ports"`
}

func (c *Listen) Name() string         { return "listen" }
func (c *Listen) Every() time.Duration { return c.Interval }

func (c *Listen) Collect(_ context.Context, raw string, _ time.Time) ([]Observation, string, error) {
	var prev listenState
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &prev)
	}
	cur := map[string]string{} // addr:port -> inode
	var firstErr error
	for _, name := range []string{"tcp", "tcp6"} {
		if err := parseListen(filepath.Join(c.ProcRoot, "net", name), name == "tcp6", cur); err != nil && firstErr == nil && name == "tcp" {
			firstErr = err
		}
	}
	if firstErr != nil {
		return nil, raw, firstErr
	}
	known := map[string]bool{}
	for _, p := range prev.Ports {
		known[p] = true
	}
	var obs []Observation
	if prev.Init {
		var owners map[string]string
		for addr, inode := range cur {
			if known[addr] {
				continue
			}
			if owners == nil {
				owners = socketOwners(c.ProcRoot)
			}
			proc := owners[inode]
			obs = append(obs, Observation{
				Type: "network", RuleID: "network.listen_new", Severity: event.Warn,
				Key:   "network.listen_new|" + addr,
				Title: "Port listen baru " + addr + " oleh " + orUnknown(proc),
				Attributes: map[string]any{
					"listen": addr, "process": Clean(proc, 120),
				},
			})
		}
	}
	ports := make([]string, 0, len(cur))
	for addr := range cur {
		ports = append(ports, addr)
	}
	sort.Strings(ports)
	out, _ := json.Marshal(listenState{Init: true, Ports: ports})
	return obs, string(out), nil
}

func orUnknown(s string) string {
	if s == "" {
		return "proses tidak diketahui"
	}
	return Clean(s, 80)
}

func parseListen(path string, v6 bool, out map[string]string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 || fields[3] != "0A" {
			continue
		}
		addr, ok := decodeAddr(fields[1], v6)
		if ok {
			out[addr] = fields[9]
		}
	}
	return scanner.Err()
}

// decodeAddr mengubah "0100007F:1F90" (little-endian per 32 bit) menjadi "127.0.0.1:8080".
func decodeAddr(s string, v6 bool) (string, bool) {
	hexIP, hexPort, ok := strings.Cut(s, ":")
	if !ok {
		return "", false
	}
	raw, err := hex.DecodeString(hexIP)
	if err != nil || (len(raw) != 4 && len(raw) != 16) || (v6 != (len(raw) == 16)) {
		return "", false
	}
	for i := 0; i+4 <= len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return "", false
	}
	return net.JoinHostPort(net.IP(raw).String(), strconv.FormatUint(port, 10)), true
}

// socketOwners memetakan inode socket ke "comm[pid]". Hanya dipanggil saat
// ada port baru karena memindai seluruh /proc/*/fd.
func socketOwners(procRoot string) map[string]string {
	owners := map[string]string{}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return owners
	}
	for _, e := range entries {
		pid := e.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		fds, err := os.ReadDir(filepath.Join(procRoot, pid, "fd"))
		if err != nil {
			continue
		}
		comm := ""
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(procRoot, pid, "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			if comm == "" {
				b, _ := os.ReadFile(filepath.Join(procRoot, pid, "comm"))
				comm = strings.TrimSpace(string(b)) + "[" + pid + "]"
			}
			owners[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = comm
		}
	}
	return owners
}
