package server

import (
	"context"
	"net/http"
	"time"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/authz"
	"github.com/Vasant18/veil/controlplane/risk"
)

// riskFor scores an agent from what it has done lately. server and tool name
// the call about to be decided; empty ones leave out the first-use factor.
func (s *Server) riskFor(ctx context.Context, a *agents.Agent, server, tool string, w risk.Weights, now time.Time) (risk.Score, error) {
	act, err := s.store.AgentActivity(ctx, a.Name, now)
	if err != nil {
		return risk.Score{}, err
	}
	findings, err := s.store.RecentFindings(ctx, a.Name, now.Add(-time.Hour).UnixMilli())
	if err != nil {
		return risk.Score{}, err
	}
	first := false
	if server != "" && tool != "" {
		seen, err := s.store.ToolSeen(ctx, a.Name, server, tool)
		if err != nil {
			return risk.Score{}, err
		}
		first = !seen
	}
	return risk.Compute(risk.Facts{
		Denied: act.DeniedLastHour, Findings: findings, FirstUse: first,
		CallsLastMinute: act.CallsLastMinute, PerMinute: act.PerMinute, Tier: a.Attrs["tier"],
	}, w), nil
}

// agentRisk shows an agent's score now and what it is made of.
func (s *Server) agentRisk(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.Agent(r.Context(), r.PathValue("name"))
	if err != nil {
		storeError(w, err)
		return
	}
	weights := risk.Defaults()
	if p, _, err := s.activeAuthz(r.Context()); err == nil {
		weights = p.RiskWeights()
	}
	score, err := s.riskFor(r.Context(), a, "", "", weights, s.now())
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, http.StatusOK, score)
}

func authzRisk(s risk.Score) authz.Risk { return authz.Risk{Score: s.Total, Factors: s.Factors} }
