package audit

import (
	"context"
	"net"
	"testing"

	"github.com/bahaaaljuboori/ewnaf/internal/models"
)

// The droplet self-test that exposed the old scanner: SSH, telnet, Redis and a
// web server open. Telnet and Redis must be flagged; nothing may be silent.
func TestExposureFlagsTheDropletBaitSetup(t *testing.T) {
	host := models.Host{Key: "203.0.113.5", IP: net.ParseIP("203.0.113.5"), Ports: []models.Port{
		{Number: 22, Protocol: "tcp", Service: "ssh", Banner: "SSH-2.0-OpenSSH_9.6"},
		{Number: 23, Protocol: "tcp", Service: "telnet", Banner: "Ubuntu 24.04 LTS login:"},
		{Number: 6379, Protocol: "tcp", Service: "redis", Banner: "-NOAUTH Authentication required."},
		{Number: 8080, Protocol: "tcp", Service: "http"},
	}}
	fs, err := (&ExposureModule{}).Run(context.Background(), host)
	if err != nil {
		t.Fatal(err)
	}
	bySvc := map[string]models.Finding{}
	for _, f := range fs {
		bySvc[f.Title] = f
	}
	if f, ok := bySvc["telnet_exposed"]; !ok || f.Severity != "high" {
		t.Errorf("telnet not flagged high: %+v", fs)
	}
	if f, ok := bySvc["redis_exposed"]; !ok || f.Severity != "high" {
		t.Errorf("redis not flagged high: %+v", fs)
	}
	if len(fs) != 4 {
		t.Errorf("want a finding per open port (4), got %d", len(fs))
	}
}

func TestRedisWithoutPasswordIsCritical(t *testing.T) {
	host := models.Host{Key: "h", Ports: []models.Port{{Number: 6379, Protocol: "tcp", Service: "redis", Banner: "+PONG"}}}
	fs := ExposureFindings(host, host.Ports)
	if len(fs) != 1 || fs[0].Severity != "critical" || fs[0].Title != "redis_no_auth" {
		t.Fatalf("want one critical redis_no_auth, got %+v", fs)
	}
}

func TestUnknownServiceIsNotFlagged(t *testing.T) {
	host := models.Host{Key: "h", Ports: []models.Port{{Number: 31337, Protocol: "tcp"}}}
	if fs := ExposureFindings(host, host.Ports); len(fs) != 0 {
		t.Fatalf("unknown service should not create findings, got %+v", fs)
	}
}
