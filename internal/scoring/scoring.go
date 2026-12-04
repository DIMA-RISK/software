package scoring

import (
	"math"
	"sort"
	"strings"

	"github.com/bahaaaljuboori/ewnaf/internal/models"
)

var severityWeight = map[string]float64{
	"critical": 10,
	"high":     7,
	"medium":   4,
	"low":      2,
	"info":     0.5,
}

// Compute aggregates findings into host and overall risk scores.
func Compute(topo *models.Topology, findings []models.Finding) models.ScoreReport {
	byHost := map[string]float64{}
	byCategory := map[string]float64{}

	for _, f := range findings {
		w := severityWeight[strings.ToLower(f.Severity)]
		if w == 0 {
			w = 1
		}
		score := w * f.Confidence
		byHost[f.HostKey] += score
		byCategory[f.Category] += score
	}

	highRisk := 0
	var overall float64
	hosts := topo.Hosts()
	if len(hosts) == 0 && len(byHost) > 0 {
		for k, v := range byHost {
			overall += v
			if v >= 5 {
				highRisk++
			}
			topo.UpsertHost(models.Host{Key: k, RiskScore: v})
		}
	} else {
		for i, h := range hosts {
			score := byHost[h.Key]
			h.RiskScore = score
			hosts[i] = h
			topo.UpsertHost(h)
			overall += score
			if score >= 5 {
				highRisk++
			}
		}
	}
	scores := make([]float64, 0, len(byHost))
	if len(hosts) > 0 {
		for _, h := range hosts {
			scores = append(scores, byHost[h.Key])
		}
	} else {
		for _, v := range byHost {
			scores = append(scores, v)
		}
	}
	mean := 0.0
	if len(scores) > 0 {
		mean = overall / float64(len(scores))
	}

	return models.ScoreReport{
		Overall:       TopDecileMean(scores),
		Mean:          mean,
		Method:        "top_decile_mean",
		ByHost:        byHost,
		ByCategory:    byCategory,
		HighRiskCount: highRisk,
	}
}

// TopDecileMean averages the worst 10% of host scores (at least one host), so a
// single critical host is not diluted by many clean ones the way a plain mean is.
func TopDecileMean(scores []float64) float64 {
	if len(scores) == 0 {
		return 0
	}
	sorted := append([]float64(nil), scores...)
	sort.Sort(sort.Reverse(sort.Float64Slice(sorted)))
	n := int(math.Ceil(float64(len(sorted)) * 0.10))
	if n < 1 {
		n = 1
	}
	sum := 0.0
	for _, v := range sorted[:n] {
		sum += v
	}
	return sum / float64(n)
}
