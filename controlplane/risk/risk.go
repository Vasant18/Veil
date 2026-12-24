// Package risk scores how much an agent has earned a second look: calls it
// was refused, findings in its traffic, a tool it never used before, a burst
// of calls, and how far it is trusted. The score is the sum of five factors,
// each capped, 0 to 100. Every factor says what it counted, so a score can be
// explained.
package risk

import (
	"fmt"
	"math"
)

// Weights cap what each factor adds.
type Weights struct {
	Denied    int
	Findings  int
	FirstUse  int
	Rate      int
	Untrusted int
}

// Defaults are the caps when a policy sets none.
func Defaults() Weights {
	return Weights{Denied: 30, Findings: 30, FirstUse: 10, Rate: 20, Untrusted: 20}
}

const (
	pointsPerDenial  = 3
	pointsPerFinding = 5
	// A burst is more than this many calls a minute, or five times the
	// agent's usual rate, whichever is more.
	minBurst       = 10
	burstOverUsual = 5
)

// Facts are what the score is made from.
type Facts struct {
	// Denied is calls the agent was refused in the last hour, not counting
	// refusals made because of its risk.
	Denied int
	// Findings is secret and injection findings in its traffic in the last hour.
	Findings int
	// FirstUse is true when the agent has not called this tool before.
	FirstUse bool
	// CallsLastMinute and PerMinute are its recent rate and its usual one.
	CallsLastMinute float64
	PerMinute       float64
	// Tier is the agent's tier attribute.
	Tier string
}

// Score is the total and its parts.
type Score struct {
	Total   int            `json:"score"`
	Factors map[string]int `json:"factors"`
	// Why says what each non-zero factor counted.
	Why []string `json:"why"`
}

// Names of the factors, in the order they are listed.
var Names = []string{"denied", "findings", "first_use", "rate", "untrusted"}

// maxCount is the most of any count that is believed. Counts come from audit
// lines and from tallies; a figure past this is a mistake or an attack, and
// either way it earns the factor's cap, never more and never less.
const maxCount = 1000

func clamp(v, lo, hi int) int { return max(lo, min(hi, v)) }

// finite is v, or 0 if it is not a usable number.
func finite(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return math.Min(v, 1e6)
}

// Compute scores facts under weights. Whatever the facts hold, every factor
// stays between 0 and its cap and the total between 0 and 100.
func Compute(f Facts, w Weights) Score {
	w = Weights{
		Denied: clamp(w.Denied, 0, 100), Findings: clamp(w.Findings, 0, 100), FirstUse: clamp(w.FirstUse, 0, 100),
		Rate: clamp(w.Rate, 0, 100), Untrusted: clamp(w.Untrusted, 0, 100),
	}
	f.Denied, f.Findings = clamp(f.Denied, 0, maxCount), clamp(f.Findings, 0, maxCount)
	f.CallsLastMinute, f.PerMinute = finite(f.CallsLastMinute), finite(f.PerMinute)

	s := Score{Factors: map[string]int{}, Why: []string{}}
	set := func(name string, points, cap int, why string) {
		points = clamp(points, 0, cap)
		s.Factors[name] = points
		s.Total += points
		if points > 0 {
			s.Why = append(s.Why, fmt.Sprintf("%s +%d: %s", name, points, why))
		}
	}
	set("denied", pointsPerDenial*f.Denied, w.Denied, fmt.Sprintf("%d calls refused in the last hour", f.Denied))
	set("findings", pointsPerFinding*f.Findings, w.Findings, fmt.Sprintf("%d secret or injection findings in the last hour", f.Findings))
	first := 0
	if f.FirstUse {
		first = w.FirstUse
	}
	set("first_use", first, w.FirstUse, "the first call to this tool")
	threshold := math.Max(minBurst, burstOverUsual*f.PerMinute)
	rate := 0
	if f.CallsLastMinute > threshold {
		rate = int(math.Ceil(float64(w.Rate) * (f.CallsLastMinute - threshold) / threshold))
	}
	set("rate", rate, w.Rate, fmt.Sprintf("%.0f calls in the last minute, above %.0f", f.CallsLastMinute, threshold))
	untrusted := 0
	if f.Tier == "untrusted" {
		untrusted = w.Untrusted
	}
	set("untrusted", untrusted, w.Untrusted, "the agent's tier is untrusted")
	s.Total = clamp(s.Total, 0, 100)
	return s
}
