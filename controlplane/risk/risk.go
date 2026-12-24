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

// Compute scores facts under weights.
func Compute(f Facts, w Weights) Score {
	s := Score{Factors: map[string]int{}, Why: []string{}}
	set := func(name string, points int, why string) {
		s.Factors[name] = points
		s.Total += points
		if points > 0 {
			s.Why = append(s.Why, fmt.Sprintf("%s +%d: %s", name, points, why))
		}
	}
	set("denied", min(w.Denied, pointsPerDenial*f.Denied), fmt.Sprintf("%d calls refused in the last hour", f.Denied))
	set("findings", min(w.Findings, pointsPerFinding*f.Findings), fmt.Sprintf("%d secret or injection findings in the last hour", f.Findings))
	first := 0
	if f.FirstUse {
		first = w.FirstUse
	}
	set("first_use", first, "the first call to this tool")
	threshold := math.Max(minBurst, burstOverUsual*f.PerMinute)
	rate := 0
	if f.CallsLastMinute > threshold {
		rate = min(w.Rate, int(math.Ceil(float64(w.Rate)*(f.CallsLastMinute-threshold)/threshold)))
	}
	set("rate", rate, fmt.Sprintf("%.0f calls in the last minute, above %.0f", f.CallsLastMinute, threshold))
	untrusted := 0
	if f.Tier == "untrusted" {
		untrusted = w.Untrusted
	}
	set("untrusted", untrusted, "the agent's tier is untrusted")
	s.Total = min(100, s.Total)
	return s
}
