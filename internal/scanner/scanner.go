package scanner

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"strings"
	"time"

	"github.com/bahaaaljuboori/ewnaf/internal/audit"
	"github.com/bahaaaljuboori/ewnaf/internal/models"
	"github.com/bahaaaljuboori/ewnaf/internal/policy"
	"github.com/bahaaaljuboori/ewnaf/internal/probe"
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
	findings []models.Finding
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
	if ctx.Err() != nil {
		// Out of time: skip remaining phases but still let the pipeline export.
		slog.Warn("scanner phase skipped: out of time", "phase", phase)
		return nil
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

	// Each tool gets its own budget and the pipeline keeps a reserve to score and
	// export, so one slow tool can never cost the whole report.
	toolCtx, cancel := context.WithTimeout(ctx, toolBudget(ctx, tool))
	defer cancel()
	args := r.buildArgs(tool)
	cmd := exec.CommandContext(toolCtx, string(tool), args...)
	// Every tool here reads its targets from stdin, one per line.
	cmd.Stdin = strings.NewReader(strings.Join(r.stdinTargets(tool, topo), "\n") + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if toolCtx.Err() != nil && ctx.Err() == nil {
			// Timed out: keep whatever it reported before the cut-off.
			added := r.ingest(tool, stdout.Bytes(), topo)
			slog.Warn("scanner hit its time budget; partial results kept", "tool", tool, "new_results", added)
			return outcomeFailed, nil
		}
		return outcomeFailed, fmt.Errorf("%s: %w: %s", tool, err, lastLine(stderr.String()))
	}
	added := r.ingest(tool, stdout.Bytes(), topo)
	slog.Info("scanner completed", "tool", tool, "bytes", stdout.Len(), "new_results", added)
	return outcomeRan, nil
}

// toolTimeouts caps each external tool.
var toolTimeouts = map[models.Tool]time.Duration{
	models.ToolNaabu:  5 * time.Minute,
	models.ToolHTTPX:  3 * time.Minute,
	models.ToolNuclei: 10 * time.Minute,
}

// exportReserve is kept free at the end of the overall deadline for scoring/export.
const exportReserve = time.Minute

func toolBudget(ctx context.Context, tool models.Tool) time.Duration {
	budget, ok := toolTimeouts[tool]
	if !ok {
		budget = 5 * time.Minute
	}
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl) - exportReserve; left < budget {
			budget = left
		}
	}
	if budget < time.Second {
		budget = time.Second
	}
	return budget
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// buildArgs: non-root, non-intrusive settings for each tool.
func (r *Runner) buildArgs(tool models.Tool) []string {
	switch tool {
	case models.ToolNaabu:
		// connect scan (no raw sockets / root), top 1000 ports, gentle rate
		return []string{"-silent", "-json", "-scan-type", "c", "-top-ports", "1000", "-rate", "100"}
	case models.ToolHTTPX:
		return []string{"-silent", "-json", "-no-color"}
	case models.ToolNuclei:
		// -as: only templates matching the detected tech stack (minutes, not hours).
		// No DoS, fuzzing, brute force or intrusive templates; rate-limited.
		return []string{"-silent", "-jsonl", "-no-color", "-disable-update-check", "-as",
			"-severity", "low,medium,high,critical",
			"-exclude-tags", "dos,fuzz,intrusive,bruteforce,brute-force",
			"-rate-limit", "50", "-timeout", "5", "-retries", "0", "-max-host-error", "15"}
	default:
		return nil
	}
}

// stdinTargets: hosts for port scanners, host:port for HTTP/template scanners.
func (r *Runner) stdinTargets(tool models.Tool, topo *models.Topology) []string {
	var out []string
	for _, h := range topo.Hosts() {
		if tool == models.ToolNaabu || len(h.Ports) == 0 {
			out = append(out, h.Key)
			continue
		}
		for _, p := range h.Ports {
			out = append(out, net.JoinHostPort(h.IP.String(), fmt.Sprint(p.Number)))
		}
	}
	return out
}

// Findings returns findings produced from external tool output.
func (r *Runner) Findings() []models.Finding { return r.findings }

// ingest parses a tool's output into the topology and findings. Returns how many
// new ports/findings it produced.
func (r *Runner) ingest(tool models.Tool, out []byte, topo *models.Topology) int {
	switch tool {
	case models.ToolNaabu:
		added := 0
		for host, ports := range ParseNaabu(out) {
			h, ok := topo.GetHost(host)
			if !ok {
				continue // never add hosts outside the scope we were given
			}
			before := map[int]bool{}
			for _, p := range h.Ports {
				before[p.Number] = true
			}
			var fresh []models.Port
			for _, p := range ports {
				if !before[p.Number] {
					p.Service = probe.ServiceForPort(p.Number)
					fresh = append(fresh, p)
				}
			}
			if len(fresh) == 0 {
				continue
			}
			h.Ports = probe.MergePorts(h.Ports, fresh)
			topo.UpsertHost(h)
			r.findings = append(r.findings, audit.ExposureFindings(h, fresh)...)
			added += len(fresh)
		}
		return added
	case models.ToolNuclei:
		fs := ParseNuclei(out, topo)
		r.findings = append(r.findings, fs...)
		return len(fs)
	case models.ToolHTTPX:
		n := 0
		for _, rec := range ParseHTTPX(out) {
			h, ok := topo.GetHost(rec.Host)
			if !ok {
				continue
			}
			for i := range h.Ports {
				if h.Ports[i].Number == rec.Port {
					h.Ports[i].Service = rec.Scheme
					if rec.Title != "" || rec.Server != "" {
						h.Ports[i].Banner = strings.TrimSpace(fmt.Sprintf("%d %s %s", rec.Status, rec.Server, rec.Title))
					}
					n++
				}
			}
			topo.UpsertHost(h)
		}
		return n
	}
	return 0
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
