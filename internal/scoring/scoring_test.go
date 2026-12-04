package scoring_test

import (
	"fmt"
	"testing"

	"github.com/bahaaaljuboori/ewnaf/internal/models"
	"github.com/bahaaaljuboori/ewnaf/internal/scoring"
)

func TestCompute(t *testing.T) {
	topo := models.NewTopology([]string{"10.0.0.0/24"})
	topo.UpsertHost(models.Host{Key: "10.0.0.1", IP: []byte{10, 0, 0, 1}})

	findings := []models.Finding{
		{HostKey: "10.0.0.1", Severity: "high", Category: "exposure", Confidence: 1.0},
		{HostKey: "10.0.0.1", Severity: "info", Category: "baseline", Confidence: 1.0},
	}

	report := scoring.Compute(topo, findings)
	if report.Overall <= 0 {
		t.Fatalf("expected positive overall score, got %f", report.Overall)
	}
	if report.ByHost["10.0.0.1"] <= 0 {
		t.Fatal("expected host score")
	}
}

// One critical host among many clean ones must not be averaged away.
func TestCriticalHostNotDiluted(t *testing.T) {
	topo := models.NewTopology([]string{"10.0.0.0/24"})
	for i := 1; i <= 20; i++ {
		topo.UpsertHost(models.Host{Key: fmt.Sprintf("10.0.0.%d", i)})
	}
	findings := []models.Finding{
		{HostKey: "10.0.0.7", Severity: "critical", Category: "exposure", Confidence: 1.0},
		{HostKey: "10.0.0.7", Severity: "high", Category: "exposure", Confidence: 1.0},
	}
	r := scoring.Compute(topo, findings)
	if r.Method != "top_decile_mean" {
		t.Fatalf("unexpected method %q", r.Method)
	}
	// 20 hosts -> top 2 averaged: (17 + 0) / 2 = 8.5, versus a plain mean of 0.85.
	if r.Overall < 8 || r.Mean > 1 {
		t.Fatalf("critical host diluted: overall=%v mean=%v", r.Overall, r.Mean)
	}
}

func TestTopDecileMean(t *testing.T) {
	if got := scoring.TopDecileMean(nil); got != 0 {
		t.Fatalf("empty: %v", got)
	}
	if got := scoring.TopDecileMean([]float64{3}); got != 3 {
		t.Fatalf("single: %v", got)
	}
	if got := scoring.TopDecileMean([]float64{1, 9, 2, 0, 0, 0, 0, 0, 0, 0, 0}); got != 5.5 {
		t.Fatalf("11 values -> top 2 (9,2) -> 5.5, got %v", got)
	}
}
