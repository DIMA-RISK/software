package scanner

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/bahaaaljuboori/ewnaf/internal/models"
)

func TestParseNaabu(t *testing.T) {
	out := []byte(`{"host":"203.0.113.5","ip":"203.0.113.5","port":22,"protocol":"tcp"}
{"ip":"203.0.113.5","port":{"Port":6379,"Protocol":0}}
203.0.113.6:443
garbage line
`)
	got := ParseNaabu(out)
	if len(got["203.0.113.5"]) != 2 || len(got["203.0.113.6"]) != 1 {
		t.Fatalf("unexpected parse: %+v", got)
	}
	if got["203.0.113.5"][1].Number != 6379 {
		t.Errorf("object-style port not parsed: %+v", got["203.0.113.5"])
	}
}

func TestParseNucleiKeepsOnlyInScopeHosts(t *testing.T) {
	topo := models.NewTopology([]string{"203.0.113.5"})
	topo.UpsertHost(models.Host{Key: "203.0.113.5", IP: net.ParseIP("203.0.113.5")})
	out := []byte(`{"template-id":"exposed-redis","info":{"name":"Redis Unauth","severity":"high"},"host":"203.0.113.5:6379","ip":"203.0.113.5","matched-at":"203.0.113.5:6379"}
{"template-id":"x","info":{"name":"Out of scope","severity":"critical"},"host":"198.51.100.1","ip":"198.51.100.1"}
{"template-id":"odd","info":{"name":"Unknown sev","severity":"unknown"},"host":"http://203.0.113.5:8080"}
`)
	fs := ParseNuclei(out, topo)
	if len(fs) != 2 {
		t.Fatalf("want 2 in-scope findings, got %d: %+v", len(fs), fs)
	}
	if fs[0].Severity != "high" || fs[0].Title != "exposed-redis" || fs[0].Category != "vulnerability" {
		t.Errorf("bad mapping: %+v", fs[0])
	}
	if fs[1].Severity != "info" {
		t.Errorf("unknown severity should map to info, got %q", fs[1].Severity)
	}
}

func TestParseHTTPX(t *testing.T) {
	out := []byte(`{"url":"https://203.0.113.5:8443","host":"203.0.113.5","port":"8443","scheme":"https","status_code":200,"title":"Admin","webserver":"nginx"}
{"url":"http://203.0.113.5"}
`)
	recs := ParseHTTPX(out)
	if len(recs) != 2 {
		t.Fatalf("want 2, got %+v", recs)
	}
	if recs[0].Port != 8443 || recs[0].Scheme != "https" || recs[0].Title != "Admin" {
		t.Errorf("bad record: %+v", recs[0])
	}
	if recs[1].Port != 80 || recs[1].Host != "203.0.113.5" {
		t.Errorf("default port/host not derived: %+v", recs[1])
	}
}

func TestToolBudgetLeavesExportReserve(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	b := toolBudget(ctx, models.ToolNuclei)
	if b > 2*time.Minute+time.Second || b < 119*time.Second {
		t.Fatalf("nuclei budget with 3m left = %v, want ~2m (1m reserved for export)", b)
	}
	if got := toolBudget(context.Background(), models.ToolHTTPX); got != 3*time.Minute {
		t.Fatalf("httpx budget without deadline = %v, want 3m", got)
	}
}
