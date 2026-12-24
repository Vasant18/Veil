package risk

import (
	"math"
	"strings"
	"testing"
)

func TestEachFactorIsCappedAndExplained(t *testing.T) {
	w := Defaults()
	for _, c := range []struct {
		name   string
		f      Facts
		factor string
		want   int
	}{
		{"nothing", Facts{}, "denied", 0},
		{"two denials", Facts{Denied: 2}, "denied", 6},
		{"many denials", Facts{Denied: 500}, "denied", 30},
		{"a finding", Facts{Findings: 1}, "findings", 5},
		{"many findings", Facts{Findings: 500}, "findings", 30},
		{"a new tool", Facts{FirstUse: true}, "first_use", 10},
		{"a known tool", Facts{FirstUse: false}, "first_use", 0},
		{"untrusted", Facts{Tier: "untrusted"}, "untrusted", 20},
		{"standard", Facts{Tier: "standard"}, "untrusted", 0},
		{"no tier", Facts{}, "untrusted", 0},
		{"a busy minute for a quiet agent", Facts{CallsLastMinute: 10}, "rate", 0},
		{"just over the quiet limit", Facts{CallsLastMinute: 11}, "rate", 2},
		{"twice the limit", Facts{CallsLastMinute: 20}, "rate", 20},
		{"far over the limit", Facts{CallsLastMinute: 5000}, "rate", 20},
		{"a busy agent's usual rate", Facts{CallsLastMinute: 100, PerMinute: 20}, "rate", 0},
		{"over a busy agent's usual rate", Facts{CallsLastMinute: 150, PerMinute: 20}, "rate", 10},
	} {
		s := Compute(c.f, w)
		if s.Factors[c.factor] != c.want {
			t.Errorf("%s: %s = %d, want %d (%+v)", c.name, c.factor, s.Factors[c.factor], c.want, s)
		}
		if len(s.Factors) != len(Names) {
			t.Errorf("%s: %d factors listed, want all %d so a rule can always read one", c.name, len(s.Factors), len(Names))
		}
	}
}

func TestTheTotalIsTheSumOfTheFactorsAndNeverPastAHundred(t *testing.T) {
	s := Compute(Facts{Denied: 2, Findings: 1, FirstUse: true, Tier: "untrusted", CallsLastMinute: 20}, Defaults())
	if s.Total != 6+5+10+20+20 {
		t.Errorf("%+v", s)
	}
	sum := 0
	for _, v := range s.Factors {
		sum += v
	}
	if sum != s.Total {
		t.Errorf("the parts do not add to the total: %+v", s)
	}
	big := Compute(Facts{Denied: 99, Findings: 99, FirstUse: true, Tier: "untrusted", CallsLastMinute: 9999}, Weights{Denied: 100, Findings: 100, FirstUse: 100, Rate: 100, Untrusted: 100})
	if big.Total != 100 {
		t.Errorf("%+v", big)
	}
	for _, line := range s.Why {
		if !strings.Contains(line, "+") {
			t.Errorf("%q", line)
		}
	}
	if len(s.Why) != 5 {
		t.Errorf("%v", s.Why)
	}
	if q := Compute(Facts{}, Defaults()); q.Total != 0 || len(q.Why) != 0 {
		t.Errorf("%+v", q)
	}
}

func TestWeightsSetTheCaps(t *testing.T) {
	f := Facts{Denied: 50, Findings: 50, FirstUse: true, Tier: "untrusted", CallsLastMinute: 999}
	s := Compute(f, Weights{Denied: 4, Findings: 3, FirstUse: 2, Rate: 1, Untrusted: 5})
	if s.Factors["denied"] != 4 || s.Factors["findings"] != 3 || s.Factors["first_use"] != 2 || s.Factors["rate"] != 1 || s.Factors["untrusted"] != 5 {
		t.Errorf("%+v", s)
	}
	if z := Compute(f, Weights{}); z.Total != 0 {
		t.Errorf("zero weights: %+v", z)
	}
}

func TestNoInputCanMoveAFactorOutsideItsRange(t *testing.T) {
	w := Defaults()
	for name, f := range map[string]Facts{
		"negative counts":   {Denied: -50, Findings: -9999, CallsLastMinute: -5, PerMinute: -5},
		"enormous counts":   {Denied: 1 << 40, Findings: 1 << 40, CallsLastMinute: 1e300, PerMinute: 1e300},
		"not a number":      {CallsLastMinute: math.NaN(), PerMinute: math.NaN()},
		"infinite":          {CallsLastMinute: math.Inf(1), PerMinute: math.Inf(-1)},
		"int extremes":      {Denied: math.MaxInt, Findings: math.MinInt},
		"a huge usual rate": {CallsLastMinute: 50, PerMinute: 1e12},
	} {
		s := Compute(f, w)
		caps := map[string]int{"denied": w.Denied, "findings": w.Findings, "first_use": w.FirstUse, "rate": w.Rate, "untrusted": w.Untrusted}
		for factor, cap := range caps {
			if v := s.Factors[factor]; v < 0 || v > cap {
				t.Errorf("%s: %s = %d, outside 0 to %d", name, factor, v, cap)
			}
		}
		if s.Total < 0 || s.Total > 100 {
			t.Errorf("%s: total %d", name, s.Total)
		}
	}
	// A count so large that multiplying it wraps around must earn the cap, not
	// wrap to a negative score.
	for _, n := range []int{math.MaxInt, 1 << 62, 6_000_000_000_000_000_000, 7_000_000_000_000_000_000} {
		if s := Compute(Facts{Denied: n, Findings: n}, w); s.Factors["denied"] != w.Denied || s.Factors["findings"] != w.Findings {
			t.Errorf("a count of %d did not earn the cap: %+v", n, s)
		}
	}
	// A negative count earns nothing; it does not cancel a real one.
	if s := Compute(Facts{Denied: -50}, w); s.Total != 0 {
		t.Errorf("%+v", s)
	}
	if s := Compute(Facts{Findings: 1 << 40}, w); s.Factors["findings"] != w.Findings {
		t.Errorf("an enormous count must earn the cap: %+v", s)
	}
	// Weights outside 0 to 100 are held to it as well.
	s := Compute(Facts{Denied: 99, FirstUse: true, Tier: "untrusted", CallsLastMinute: 9999}, Weights{Denied: -5, Findings: 500, FirstUse: 1 << 40, Rate: -1, Untrusted: 9999})
	for factor, v := range s.Factors {
		if v < 0 || v > 100 {
			t.Errorf("%s = %d", factor, v)
		}
	}
	if s.Total < 0 || s.Total > 100 {
		t.Errorf("%+v", s)
	}
}
