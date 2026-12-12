package audit

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bahaaaljuboori/ewnaf/internal/models"
	"github.com/bahaaaljuboori/ewnaf/internal/probe"
)

// Module represents a pluggable audit domain from EWNAF docs.
type Module interface {
	Name() string
	Run(ctx context.Context, host models.Host) ([]models.Finding, error)
}

// Registry holds ordered audit modules.
type Registry struct {
	modules []Module
}

func NewRegistry(mods ...Module) *Registry {
	return &Registry{modules: mods}
}

func DefaultRegistry() *Registry {
	return NewRegistry(
		&BaselineModule{},
		&ExposureModule{},
	)
}

// RunAll executes audit modules for every host in topology.
func RunAll(ctx context.Context, topo *models.Topology, session *models.SessionState, reg *Registry) ([]models.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session.SetPhase("audits")

	var all []models.Finding
	for _, h := range topo.Hosts() {
		if err := ctx.Err(); err != nil {
			return all, err
		}
		updated := h
		for _, mod := range reg.modules {
			findings, err := mod.Run(ctx, h)
			if err != nil {
				slog.Warn("audit module failed", "module", mod.Name(), "host", h.Key, "error", err)
				continue
			}
			all = append(all, findings...)
			updated.Findings = append(updated.Findings, findings...)
		}
		topo.UpsertHost(updated)
	}

	slog.Info("audits complete", "findings", len(all))
	return all, nil
}

// BaselineModule checks host metadata completeness.
type BaselineModule struct{}

func (m *BaselineModule) Name() string { return "baseline" }

func (m *BaselineModule) Run(ctx context.Context, host models.Host) ([]models.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var findings []models.Finding
	if host.Hostname == "" {
		findings = append(findings, newFinding(host, "baseline", "info", "missing_reverse_dns",
			"No PTR record resolved for host", 0.6))
	}
	conf := probe.Confidence(host)
	if conf < 0.8 {
		findings = append(findings, newFinding(host, "baseline", "low", "low_probe_confidence",
			fmt.Sprintf("Probe confidence %.2f below threshold", conf), conf))
	}
	return findings, nil
}

// ExposureModule flags risky services from the open ports found by the port scan.
type ExposureModule struct{}

func (m *ExposureModule) Name() string { return "exposure" }

func (m *ExposureModule) Run(ctx context.Context, host models.Host) ([]models.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ExposureFindings(host, host.Ports), nil
}

type exposureRule struct {
	severity string
	title    string
	why      string
}

// exposureRules: what it means when a service is reachable from where we scan.
var exposureRules = map[string]exposureRule{
	"telnet":        {"high", "telnet_exposed", "Telnet sends logins in clear text and is a top brute-force target"},
	"rlogin":        {"high", "legacy_remote_shell_exposed", "rlogin/rsh/rexec trust the network and send data in clear text"},
	"rexec":         {"high", "legacy_remote_shell_exposed", "rlogin/rsh/rexec trust the network and send data in clear text"},
	"rsh":           {"high", "legacy_remote_shell_exposed", "rlogin/rsh/rexec trust the network and send data in clear text"},
	"smb":           {"high", "smb_exposed", "SMB file sharing exposed (ransomware and worm entry point)"},
	"netbios":       {"high", "netbios_exposed", "NetBIOS exposed (leaks host/user info, pairs with SMB attacks)"},
	"msrpc":         {"medium", "msrpc_exposed", "Windows RPC endpoint mapper exposed"},
	"rdp":           {"high", "rdp_exposed", "Remote Desktop exposed (top ransomware entry point; needs VPN/MFA)"},
	"vnc":           {"high", "vnc_exposed", "VNC remote desktop exposed (often weak or no password)"},
	"winrm":         {"high", "winrm_exposed", "Windows Remote Management exposed"},
	"x11":           {"high", "x11_exposed", "X11 display server exposed (keystroke/screen capture risk)"},
	"ftp":           {"medium", "ftp_exposed", "FTP sends credentials and files in clear text"},
	"mysql":         {"high", "database_exposed", "Database port reachable from the internet"},
	"postgresql":    {"high", "database_exposed", "Database port reachable from the internet"},
	"mssql":         {"high", "database_exposed", "Database port reachable from the internet"},
	"oracle":        {"high", "database_exposed", "Database port reachable from the internet"},
	"mongodb":       {"high", "database_exposed", "Database port reachable from the internet"},
	"cassandra":     {"high", "database_exposed", "Database port reachable from the internet"},
	"couchdb":       {"high", "database_exposed", "Database port reachable from the internet"},
	"neo4j":         {"high", "database_exposed", "Database port reachable from the internet"},
	"elasticsearch": {"high", "database_exposed", "Search database reachable from the internet (frequent data-leak source)"},
	"redis":         {"high", "redis_exposed", "Redis reachable from the internet"},
	"memcached":     {"high", "memcached_exposed", "Memcached reachable (data leak + DDoS amplification)"},
	"docker":        {"critical", "docker_api_exposed", "Docker API exposed: anyone who reaches it can run containers as root"},
	"etcd":          {"critical", "etcd_exposed", "etcd exposed (holds cluster secrets)"},
	"kubelet":       {"critical", "kubelet_exposed", "Kubelet API exposed (container exec on the node)"},
	"kubernetes":    {"medium", "kubernetes_api_exposed", "Kubernetes API server reachable from the internet"},
	"zookeeper":     {"high", "zookeeper_exposed", "ZooKeeper exposed (cluster config, often unauthenticated)"},
	"consul":        {"high", "consul_exposed", "Consul API exposed (service config, sometimes remote exec)"},
	"java-rmi":      {"high", "java_rmi_exposed", "Java RMI exposed (deserialization attacks)"},
	"snmp":          {"medium", "snmp_exposed", "SNMP exposed (default community strings leak config)"},
	"ldap":          {"medium", "ldap_exposed", "LDAP directory reachable from the internet"},
	"rsync":         {"medium", "rsync_exposed", "rsync daemon exposed (often allows anonymous file listing)"},
	"nfs":           {"high", "nfs_exposed", "NFS file shares reachable from the internet"},
	"rpcbind":       {"medium", "rpcbind_exposed", "rpcbind exposed (maps NFS/RPC services; DDoS amplification)"},
	"socks":         {"medium", "open_proxy_risk", "SOCKS proxy reachable (possible open proxy)"},
	"http-proxy":    {"medium", "open_proxy_risk", "HTTP proxy reachable (possible open proxy)"},
	"webmin":        {"medium", "admin_panel_exposed", "Server admin panel reachable from the internet"},
	"cpanel":        {"medium", "admin_panel_exposed", "Server admin panel reachable from the internet"},
	"whm":           {"medium", "admin_panel_exposed", "Server admin panel reachable from the internet"},
	"kibana":        {"medium", "admin_panel_exposed", "Kibana dashboard reachable from the internet"},
	"rabbitmq":      {"medium", "admin_panel_exposed", "RabbitMQ management UI reachable from the internet"},
	"glassfish":     {"medium", "admin_panel_exposed", "App server admin console reachable from the internet"},
	"weblogic":      {"high", "weblogic_exposed", "WebLogic reachable (long history of remote-code-execution bugs)"},
	"amqp":          {"medium", "message_broker_exposed", "Message broker reachable from the internet"},
	"kafka":         {"medium", "message_broker_exposed", "Message broker reachable from the internet"},
	"mqtt":          {"medium", "message_broker_exposed", "MQTT broker reachable (IoT; often no auth)"},
	"jetdirect":     {"medium", "printer_exposed", "Network printer reachable from the internet"},
	"ipp":           {"medium", "printer_exposed", "Network printer reachable from the internet"},
	"git":           {"medium", "git_daemon_exposed", "git daemon exposed (source code may be readable)"},
	"pptp":          {"medium", "weak_vpn_protocol", "PPTP VPN uses broken encryption"},
	"ssh":           {"info", "ssh_exposed", "SSH reachable (fine with keys only + rate limiting)"},
	"http":          {"info", "web_service_detected", "Web service"},
	"https":         {"info", "web_service_detected", "Web service (TLS)"},
}

// ExposureFindings turns open ports into findings. Used by the audit phase and
// again for ports that external scanners discover later.
func ExposureFindings(host models.Host, ports []models.Port) []models.Finding {
	var findings []models.Finding
	for _, p := range ports {
		svc := p.Service
		rule, ok := exposureRules[svc]
		if !ok {
			continue
		}
		desc := fmt.Sprintf("%s on %d/%s: %s", svc, p.Number, p.Protocol, rule.why)
		sev, title := rule.severity, rule.title
		conf := 0.85
		if p.Banner != "" {
			conf = 0.95 // the service told us what it is
		}
		if svc == "redis" {
			b := strings.ToLower(p.Banner)
			switch {
			case strings.HasPrefix(b, "+pong"):
				sev, title = "critical", "redis_no_auth"
				desc = fmt.Sprintf("Redis on %d/%s answers commands without a password (full data read/write, often server takeover)", p.Number, p.Protocol)
			case strings.Contains(b, "noauth"):
				desc += " (password required, but it should not be internet-facing)"
			}
		}
		f := newFinding(host, "exposure", sev, title, desc, conf)
		f.Evidence = p.Banner
		findings = append(findings, f)
	}
	return findings
}

var findingSeq atomic.Uint64

func newFinding(host models.Host, cat, sev, title, desc string, conf float64) models.Finding {
	return models.Finding{
		ID:          fmt.Sprintf("%s-%s-%d-%d", host.Key, cat, time.Now().UnixNano(), findingSeq.Add(1)),
		HostKey:     host.Key,
		Category:    cat,
		Severity:    sev,
		Title:       title,
		Description: desc,
		Source:      "ewnaf-audit",
		Confidence:  conf,
		Timestamp:   time.Now().UTC(),
	}
}
