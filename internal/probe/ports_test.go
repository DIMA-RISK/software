package probe

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/bahaaaljuboori/ewnaf/internal/models"
)

// bait starts a local TCP service that sends greeting on connect (or, if
// greeting is empty, answers reply to whatever it receives). Returns its port.
func bait(t *testing.T, greeting, reply string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if greeting != "" {
					_, _ = c.Write([]byte(greeting))
					return
				}
				buf := make([]byte, 64)
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				if n, _ := c.Read(buf); n > 0 && reply != "" {
					_, _ = c.Write([]byte(reply))
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

func TestScanHostFindsOpenPortsAndIdentifiesServices(t *testing.T) {
	ssh := bait(t, "SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n", "")
	telnet := bait(t, "Ubuntu 24.04 LTS\r\nlogin: ", "")
	web := bait(t, "HTTP/1.0 200 OK\r\nServer: test\r\n\r\n", "")
	closed := closedPort(t)

	ports := ScanHost(context.Background(), net.ParseIP("127.0.0.1"),
		[]int{ssh, telnet, web, closed}, ScanOptions{GrabBanners: true, ReadTimeout: time.Second})

	got := map[int]models.Port{}
	for _, p := range ports {
		got[p.Number] = p
	}
	if len(got) != 3 {
		t.Fatalf("want 3 open ports, got %d: %+v", len(got), ports)
	}
	if _, ok := got[closed]; ok {
		t.Fatal("closed port reported open")
	}
	for port, want := range map[int]string{ssh: "ssh", telnet: "telnet", web: "http"} {
		if got[port].Service != want {
			t.Errorf("port %d: service %q, want %q (banner %q)", port, got[port].Service, want, got[port].Banner)
		}
	}
}

func TestServiceFromBanner(t *testing.T) {
	cases := map[string]string{
		"SSH-2.0-OpenSSH_8.9":                "ssh",
		"+PONG":                              "redis",
		"-NOAUTH Authentication required.":   "redis",
		"220 ProFTPD Server (FTP) ready":     "ftp",
		"220 mail.example.com ESMTP Postfix": "smtp",
		"RFB 003.008":                        "vnc",
		"HTTP/1.1 404 Not Found":             "http",
		"Debian GNU/Linux 12 host login:":    "telnet",
		"":                                   "",
		"random bytes":                       "",
	}
	for banner, want := range cases {
		if got := ServiceFromBanner(banner); got != want {
			t.Errorf("ServiceFromBanner(%q) = %q, want %q", banner, got, want)
		}
	}
}

func TestPortsForMode(t *testing.T) {
	if len(PortsForMode(models.ModePassive)) != 0 {
		t.Error("passive mode must not connect to any port")
	}
	std := PortsForMode(models.ModeStandard)
	for _, must := range []int{22, 23, 445, 3389, 3306, 5432, 6379, 27017, 9200, 2375} {
		if !contains(std, must) {
			t.Errorf("standard ports missing %d", must)
		}
	}
	if len(PortsForMode(models.ModeDeep)) <= len(std) {
		t.Error("deep should check more ports than standard")
	}
}

func TestSampleNetworkSizes(t *testing.T) {
	_, n24, _ := net.ParseCIDR("10.0.0.0/24")
	if got := len(sampleNetwork(n24, 256)); got != 254 {
		t.Errorf("/24 standard sweep: %d hosts, want 254", got)
	}
	_, n30, _ := net.ParseCIDR("10.0.0.0/30")
	if got := len(sampleNetwork(n30, 256)); got != 2 {
		t.Errorf("/30: %d hosts, want 2", got)
	}
	_, n32, _ := net.ParseCIDR("10.0.0.5/32")
	if got := len(sampleNetwork(n32, 256)); got != 1 {
		t.Errorf("/32: %d hosts, want 1", got)
	}
}

func contains(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
