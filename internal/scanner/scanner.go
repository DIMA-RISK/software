package scanner

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
	"time"

	"github.com/bahaaaljuboori/ewnaf/internal/models"
	"github.com/bahaaaljuboori/ewnaf/internal/policy"
)

// Phase represents the three governed scanner integration phases from EWNAF docs.
type Phase int

const (
	PhaseRecon Phase = iota + 1
	PhaseValidate
	PhaseExploit // template/exposure validation, not exploitation
)

// Runner executes external tools when policy permits.
type Runner struct {
	policy   *policy.Engine
	jobs     int
	coverage models.Coverage
	// lookPath is swappable in tests; defaults to exec.LookPath.
	lookPath func(string) (string, error)
}

// Tool outcomes recorded in the coverage report.
const (
	outcomeRan       = "ran"
	outcomeMissing   = "missing"
	outcomeNeedsRoot = "needs_root"
	outcomeNoTargets = "no_targets"
	outcomeFailed    = "failed"
)

func NewRunner(eng *policy.Engine, jobs int) *Runner {
	return &Runner{policy: eng, jobs: jobs, lookPath: exec.LookPath}
}

// Coverage returns what actually ran across all phases so far, with Ratio and
// Complete filled in. A scan is Complete only if every eligible tool ran.
func (r *Runner) Coverage() models.Coverage {
	c := r.coverage
	for _, l := range []*[]string{&c.Ran, &c.Missing, &c.PolicySkipped, &c.NeedsRoot, &c.Failed, &c.NoTargets} {
		if *l == nil {
			*l = []string{} // JSON [] instead of null, easier for the app
		}
	}
	eligible := c.Planned - len(c.PolicySkipped)
	if eligible > 0 {
		c.Ratio = float64(len(c.Ran)) / float64(eligible)
	}
	c.Complete = eligible > 0 && len(c.Ran) == eligible
	return c
}

func (r *Runner) record(tool models.Tool, outcome string) {
	name := string(tool)
	switch outcome {
	case outcomeRan:
		r.coverage.Ran = append(r.coverage.Ran, name)
	case outcomeMissing:
		r.coverage.Missing = append(r.coverage.Missing, name)
	case outcomeNeedsRoot:
		r.coverage.NeedsRoot = append(r.coverage.NeedsRoot, name)
	case outcomeNoTargets:
		r.coverage.NoTargets = append(r.coverage.NoTargets, name)
	default:
		r.coverage.Failed = append(r.coverage.Failed, name)
	}
}

// RunPipeline executes allowed scanner tools in governed order.
func (r *Runner) RunPipeline(ctx context.Context, phase Phase, topo *models.Topology, session *models.SessionState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	session.SetPhase(fmt.Sprintf("scanners_phase_%d", phase))

	tools := r.toolsForPhase(phase)
	ranAny := false
	for _, tool := range tools {
		r.coverage.Planned++
		entry, err := r.policy.AllowTool(tool)
		if err != nil {
			slog.Info("scanner skipped by policy", "tool", tool, "reason", err)
			r.coverage.PolicySkipped = append(r.coverage.PolicySkipped, string(tool))
			continue
		}
		outcome, err := r.invoke(ctx, tool, entry, topo)
		if err != nil {
			slog.Warn("scanner invocation failed", "tool", tool, "error", err)
		}
		r.record(tool, outcome)
		ranAny = ranAny || outcome == outcomeRan
	}
	if !ranAny {
		// Nothing really ran in this phase: say so instead of looking like a clean pass.
		StubResult(session, phase)
	}
	return nil
}

func (r *Runner) toolsForPhase(phase Phase) []models.Tool {
	switch phase {
	case PhaseRecon:
		return []models.Tool{models.ToolNaabu, models.ToolP0f, models.ToolGhostProbe}
	case PhaseValidate:
		return []models.Tool{models.ToolHTTPX, models.ToolNuclei}
	case PhaseExploit:
		return []models.Tool{models.ToolKatana, models.ToolPhaseX}
	default:
		return nil
	}
}

func (r *Runner) invoke(ctx context.Context, tool models.Tool, entry policy.MatrixEntry, topo *models.Topology) (string, error) {
	lookPath := r.lookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if _, err := lookPath(string(tool)); err != nil {
		slog.Warn("external tool not installed; scan coverage reduced", "tool", tool)
		return outcomeMissing, nil
	}
	if entry.RequiresRoot {
		slog.Warn("tool requires elevated privileges; skipping in unprivileged Go port", "tool", tool)
		return outcomeNeedsRoot, nil
	}

	targets := make([]string, 0, len(topo.Hosts()))
	for _, h := range topo.Hosts() {
		targets = append(targets, h.Key)
	}
	if len(targets) == 0 {
		return outcomeNoTargets, nil
	}

	args := r.buildArgs(tool, targets)
	cmd := exec.CommandContext(ctx, string(tool), args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return outcomeFailed, fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(string(out)))
	}
	slog.Info("scanner completed", "tool", tool, "bytes", len(out))
	return outcomeRan, nil
}

func (r *Runner) buildArgs(tool models.Tool, targets []string) []string {
	switch tool {
	case models.ToolHTTPX:
		return append([]string{"-silent", "-status-code"}, targets...)
	case models.ToolNaabu:
		return []string{"-host", strings.Join(targets, ","), "-silent"}
	default:
		return targets
	}
}

// AvailableTools returns which configured tools exist on PATH and are policy-allowed.
func (r *Runner) AvailableTools(ctx context.Context) []models.Tool {
	_ = ctx
	var out []models.Tool
	for _, t := range []models.Tool{
		models.ToolNaabu, models.ToolHTTPX, models.ToolNuclei,
		models.ToolKatana, models.ToolGhostProbe, models.ToolP0f, models.ToolPhaseX,
	} {
		if _, err := r.policy.AllowTool(t); err != nil {
			continue
		}
		if _, err := exec.LookPath(string(t)); err == nil {
			out = append(out, t)
		}
	}
	return out
}

// StubResult records scanner phase metadata when tools are unavailable.
func StubResult(session *models.SessionState, phase Phase) {
	session.Blackboard[fmt.Sprintf("scanner_phase_%d", phase)] = map[string]interface{}{
		"completed_at": time.Now().UTC(),
		"status":       "governed_stub",
	}
}
