package probe

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bahaaaljuboori/ewnaf/internal/models"
	"github.com/bahaaaljuboori/ewnaf/internal/policy"
)

// StandardPorts are the TCP ports checked in standard mode: the services that
// most often show up in breach reports (remote access, file sharing, databases,
// admin panels, container/orchestration APIs) plus common web ports.
var StandardPorts = []int{
	21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 161, 389, 443, 445,
	465, 500, 512, 513, 514, 587, 631, 636, 873, 993, 995, 1080, 1099, 1433, 1521,
	1723, 1883, 2049, 2082, 2083, 2086, 2087, 2181, 2375, 2376, 2379, 3000, 3128,
	3268, 3306, 3389, 4443, 4848, 5000, 5060, 5432, 5601, 5672, 5900, 5901, 5984,
	5985, 5986, 6000, 6379, 6443, 7001, 7474, 8000, 8008, 8080, 8081, 8088, 8443,
	8500, 8888, 9000, 9042, 9090, 9092, 9100, 9200, 9300, 9418, 10000, 10250,
	11211, 15672, 27017, 27018, 50000,
}

// DeepPorts returns ports 1-1024 plus every StandardPorts entry above 1024.
func DeepPorts() []int {
	seen := map[int]bool{}
	var out []int
	for p := 1; p <= 1024; p++ {
		seen[p] = true
		out = append(out, p)
	}
	for _, p := range StandardPorts {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// PortsForMode picks the port list for a scan mode. Passive mode never connects.
func PortsForMode(mode models.ScanMode) []int {
	switch mode {
	case models.ModeDeep:
		return DeepPorts()
	case models.ModeStandard:
		return append([]int(nil), StandardPorts...)
	default:
		return nil
	}
}

// wellKnown maps a port number to its usual service, used when no banner says otherwise.
var wellKnown = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http",
	110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap", 161: "snmp",
	389: "ldap", 443: "https", 445: "smb", 465: "smtps", 512: "rexec", 513: "rlogin",
	514: "rsh", 587: "smtp", 631: "ipp", 636: "ldaps", 873: "rsync", 993: "imaps",
	995: "pop3s", 1080: "socks", 1099: "java-rmi", 1433: "mssql", 1521: "oracle",
	1723: "pptp", 1883: "mqtt", 2049: "nfs", 2082: "cpanel", 2083: "cpanel",
	2086: "whm", 2087: "whm", 2181: "zookeeper", 2375: "docker", 2376: "docker-tls",
	2379: "etcd", 3000: "http", 3128: "http-proxy", 3268: "ldap", 3306: "mysql",
	3389: "rdp", 4443: "https", 4848: "glassfish", 5000: "http", 5060: "sip",
	5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc", 5901: "vnc",
	5984: "couchdb", 5985: "winrm", 5986: "winrm", 6000: "x11", 6379: "redis",
	6443: "kubernetes", 7001: "weblogic", 7474: "neo4j", 8000: "http", 8008: "http",
	8080: "http", 8081: "http", 8088: "http", 8443: "https", 8500: "consul",
	8888: "http", 9000: "http", 9042: "cassandra", 9090: "http", 9092: "kafka",
	9100: "jetdirect", 9200: "elasticsearch", 9300: "elasticsearch", 9418: "git",
	10000: "webmin", 10250: "kubelet", 11211: "memcached", 15672: "rabbitmq",
	27017: "mongodb", 27018: "mongodb", 50000: "http",
}

// ServiceForPort returns the conventional service name for a port, or "".
func ServiceForPort(port int) string { return wellKnown[port] }

// ScanOptions tunes a TCP connect scan.
type ScanOptions struct {
	Concurrency int           // parallel connections (default 50)
	RatePerSec  int           // max new connections per second across the scan (0 = unlimited)
	DialTimeout time.Duration // per-port connect timeout (default 1.5s)
	ReadTimeout time.Duration // banner read timeout (default 1.5s)
	GrabBanners bool
}

func (o *ScanOptions) defaults() {
	if o.Concurrency <= 0 {
		o.Concurrency = 50
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = 1500 * time.Millisecond
	}
	if o.ReadTimeout <= 0 {
		o.ReadTimeout = 1500 * time.Millisecond
	}
}

// ScanHost runs a TCP connect scan (no raw sockets, no root) of ports on ip and
// returns the open ones, sorted, with a service name and banner when available.
func ScanHost(ctx context.Context, ip net.IP, ports []int, opts ScanOptions) []models.Port {
	opts.defaults()
	var (
		mu   sync.Mutex
		open []models.Port
		wg   sync.WaitGroup
	)
	sem := make(chan struct{}, opts.Concurrency)
	var tick <-chan time.Time
	if opts.RatePerSec > 0 {
		t := time.NewTicker(time.Second / time.Duration(opts.RatePerSec))
		defer t.Stop()
		tick = t.C
	}

loop:
	for _, p := range ports {
		if tick != nil {
			select {
			case <-ctx.Done():
				break loop
			case <-tick:
			}
		}
		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			defer func() { <-sem }()
			if pt, ok := checkPort(ctx, ip, port, opts); ok {
				mu.Lock()
				open = append(open, pt)
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	sort.Slice(open, func(i, j int) bool { return open[i].Number < open[j].Number })
	return open
}

func checkPort(ctx context.Context, ip net.IP, port int, opts ScanOptions) (models.Port, bool) {
	addr := net.JoinHostPort(ip.String(), fmt.Sprint(port))
	d := net.Dialer{Timeout: opts.DialTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return models.Port{}, false
	}
	defer conn.Close()
	pt := models.Port{Number: port, Protocol: "tcp", State: "open", Service: ServiceForPort(port)}
	if opts.GrabBanners {
		banner := grabBanner(conn, port, opts.ReadTimeout)
		pt.Banner = banner
		if svc := ServiceFromBanner(banner); svc != "" {
			pt.Service = svc
		}
	}
	return pt, true
}

// grabBanner reads what a service says first. A few protocols only answer
// after a harmless request, so we send one read-only greeting for those.
func grabBanner(conn net.Conn, port int, timeout time.Duration) string {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	if n == 0 {
		// Silent service: try read-only probes (Redis PING, HTTP HEAD).
		var probe []byte
		switch ServiceForPort(port) {
		case "redis":
			probe = []byte("PING\r\n")
		case "http", "http-proxy":
			probe = []byte("HEAD / HTTP/1.0\r\n\r\n")
		case "memcached":
			probe = []byte("version\r\n")
		}
		if probe == nil {
			return ""
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(probe); err != nil {
			return ""
		}
		n, _ = conn.Read(buf)
	}
	return sanitizeBanner(buf[:n])
}

func sanitizeBanner(b []byte) string {
	b = bytes.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, b)
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// ServiceFromBanner identifies a service from its greeting, so services on
// non-standard ports are still recognised. Returns "" when unknown.
func ServiceFromBanner(banner string) string {
	b := strings.ToLower(banner)
	switch {
	case b == "":
		return ""
	case strings.HasPrefix(b, "ssh-"):
		return "ssh"
	case strings.HasPrefix(b, "+pong"), strings.Contains(b, "-noauth"), strings.HasPrefix(b, "-err wrong number"), strings.Contains(b, "redis"):
		return "redis"
	case strings.HasPrefix(b, "http/"):
		return "http"
	case strings.HasPrefix(b, "220") && strings.Contains(b, "ftp"):
		return "ftp"
	case strings.HasPrefix(b, "220") && (strings.Contains(b, "smtp") || strings.Contains(b, "esmtp")):
		return "smtp"
	case strings.HasPrefix(b, "rfb "):
		return "vnc"
	case strings.HasPrefix(b, "version ") && strings.Contains(b, "."):
		return "memcached"
	case strings.Contains(b, "login:"), strings.Contains(b, "username:"), strings.Contains(b, "telnet"):
		return "telnet"
	case strings.Contains(b, "mysql") || strings.Contains(b, "mariadb"):
		return "mysql"
	}
	return ""
}

// ScanTopology port-scans every host in the topology according to the policy,
// then drops hosts with nothing open (they add noise, not risk).
func ScanTopology(ctx context.Context, topo *models.Topology, eng *policy.Engine, session *models.SessionState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	session.SetPhase("port_scan")
	ports := PortsForMode(eng.Mode())
	if len(ports) == 0 {
		slog.Info("port scan skipped", "reason", "passive mode does not connect to hosts")
		return nil
	}
	rate := 0
	if session.Traffic.MaxPacketsPerS > 0 {
		rate = session.Traffic.MaxPacketsPerS
	}
	opts := ScanOptions{RatePerSec: rate, GrabBanners: true}

	hosts := topo.Hosts()
	alive := 0
	for _, h := range hosts {
		if err := ctx.Err(); err != nil {
			return err
		}
		h.Ports = mergePorts(h.Ports, ScanHost(ctx, h.IP, ports, opts))
		if len(h.Ports) == 0 && len(hosts) > 1 {
			topo.RemoveHost(h.Key)
			continue
		}
		if len(h.Ports) > 0 {
			alive++
		}
		if h.Hostname == "" {
			if names, err := net.DefaultResolver.LookupAddr(ctx, h.IP.String()); err == nil && len(names) > 0 {
				h.Hostname = strings.TrimSuffix(names[0], ".")
			}
		}
		topo.UpsertHost(h)
	}
	session.ProbeResults["ports_checked"] = len(ports)
	session.ProbeResults["hosts_alive"] = alive
	slog.Info("port scan complete", "hosts_scanned", len(hosts), "hosts_alive", alive, "ports_per_host", len(ports))
	return nil
}

// mergePorts adds ports from b not already in a (by number/protocol).
func mergePorts(a, b []models.Port) []models.Port {
	seen := map[string]int{}
	for i, p := range a {
		seen[fmt.Sprintf("%d/%s", p.Number, p.Protocol)] = i
	}
	for _, p := range b {
		k := fmt.Sprintf("%d/%s", p.Number, p.Protocol)
		if i, ok := seen[k]; ok {
			if a[i].Service == "" {
				a[i].Service = p.Service
			}
			if a[i].Banner == "" {
				a[i].Banner = p.Banner
			}
			continue
		}
		seen[k] = len(a)
		a = append(a, p)
	}
	sort.Slice(a, func(i, j int) bool { return a[i].Number < a[j].Number })
	return a
}

// MergePorts is the exported form used by other phases (external scanners).
func MergePorts(a, b []models.Port) []models.Port { return mergePorts(a, b) }
