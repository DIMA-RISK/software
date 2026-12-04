package scanner

import (
	"context"
	"errors"
	"testing"

	"github.com/bahaaaljuboori/ewnaf/internal/models"
	"github.com/bahaaaljuboori/ewnaf/internal/policy"
)

func newTestRunner(t *testing.T, mode models.ScanMode, sec models.SecurityLevel) *Runner {
	t.Helper()
	eng, err := policy.NewEngine(mode, sec)
	if err != nil {
		t.Fatal(err)
	}
	r := NewRunner(eng, 1)
	r.lookPath = func(string) (string, error) { return "", errors.New("not installed") }
	return r
}

func runAllPhases(t *testing.T, r *Runner) *models.SessionState {
	t.Helper()
	topo := models.NewTopology([]string{"10.0.0.0/30"})
	topo.UpsertHost(models.Host{Key: "10.0.0.1"})
	session := models.NewSessionState("test", t.TempDir(), models.ModeStandard, models.SecurityStrict, 1)
	for _, p := range []Phase{PhaseRecon, PhaseValidate, PhaseExploit} {
		if err := r.RunPipeline(context.Background(), p, topo, session); err != nil {
			t.Fatal(err)
		}
	}
	return session
}

// With no external tools installed, coverage must say "nothing ran" instead of
// letting the report look like a clean scan.
func TestCoverageWhenToolsMissing(t *testing.T) {
	r := newTestRunner(t, models.ModeStandard, models.SecurityStrict)
	session := runAllPhases(t, r)
	c := r.Coverage()

	if c.Planned == 0 {
		t.Fatal("expected planned tools")
	}
	if len(c.Ran) != 0 {
		t.Fatalf("nothing should have run, got %v", c.Ran)
	}
	if c.Complete {
		t.Fatal("coverage must not be complete when no tool ran")
	}
	if c.Ratio != 0 {
		t.Fatalf("ratio should be 0, got %v", c.Ratio)
	}
	if len(c.Missing)+len(c.NeedsRoot) != c.Planned-len(c.PolicySkipped) {
		t.Fatalf("every eligible tool should be missing or need root: %+v", c)
	}
	if _, ok := session.Blackboard["scanner_phase_1"]; !ok {
		t.Fatal("a phase where nothing ran should be recorded as a stub")
	}
}

func TestCoverageRatioAndComplete(t *testing.T) {
	r := &Runner{}
	r.coverage.Planned = 4
	r.coverage.PolicySkipped = []string{"x"}
	r.record("a", outcomeRan)
	r.record("b", outcomeRan)
	r.record("c", outcomeMissing)
	c := r.Coverage()
	if c.Complete || c.Ratio < 0.66 || c.Ratio > 0.67 {
		t.Fatalf("want 2/3 incomplete, got ratio=%v complete=%v", c.Ratio, c.Complete)
	}
	r.coverage.Missing = nil
	r.record("c", outcomeRan)
	if c := r.Coverage(); !c.Complete || c.Ratio != 1 {
		t.Fatalf("want complete, got %+v", c)
	}
}
