package server

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"

	"github.com/Vasant18/veil/controlplane/agents"
)

type agentBody struct {
	Name  string            `json:"name"`
	Owner string            `json:"owner"`
	Roles []string          `json:"roles"`
	Attrs map[string]string `json:"attrs"`
	Keys  []string          `json:"keys"`
}

func decode(w http.ResponseWriter, r *http.Request, max int64, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, max))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "not a valid request: "+err.Error())
		return false
	}
	return true
}

// addAgent registers an agent, with its first keys.
func (s *Server) addAgent(w http.ResponseWriter, r *http.Request) {
	var b agentBody
	if !decode(w, r, 64<<10, &b) {
		return
	}
	var pubs []ed25519.PublicKey
	for _, k := range b.Keys {
		pub, err := agents.ParsePublic(k)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		pubs = append(pubs, pub)
	}
	a := agents.Agent{Name: b.Name, Owner: b.Owner, Roles: b.Roles, Attrs: b.Attrs, Status: agents.Active}
	if err := s.store.AddAgent(r.Context(), a, pubs...); err != nil {
		storeError(w, err)
		return
	}
	kids := make([]string, 0, len(pubs))
	for _, pub := range pubs {
		kids = append(kids, agents.KeyID(pub))
	}
	if !s.recorded(w, r, "agent.add", map[string]any{"agent": a.Name, "owner": a.Owner, "roles": a.Roles, "attrs": a.Attrs, "keys": kids}) {
		return
	}
	s.getAgentStatus(w, r, a.Name, http.StatusCreated)
}

func (s *Server) getAgentStatus(w http.ResponseWriter, r *http.Request, name string, status int) {
	a, err := s.store.Agent(r.Context(), name)
	if err != nil {
		storeError(w, err)
		return
	}
	reply(w, status, a)
}

func (s *Server) getAgent(w http.ResponseWriter, r *http.Request) {
	s.getAgentStatus(w, r, r.PathValue("name"), http.StatusOK)
}

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Agents(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	if list == nil {
		list = []agents.Agent{}
	}
	reply(w, http.StatusOK, list)
}

// updateAgent replaces an agent's owner, roles and attributes; its status
// and keys have their own routes.
func (s *Server) updateAgent(w http.ResponseWriter, r *http.Request) {
	var b agentBody
	if !decode(w, r, 64<<10, &b) {
		return
	}
	name := r.PathValue("name")
	if b.Name != "" && b.Name != name || len(b.Keys) > 0 {
		fail(w, http.StatusBadRequest, "the name is the path's, and keys have their own route")
		return
	}
	old, err := s.store.Agent(r.Context(), name)
	if err != nil {
		storeError(w, err)
		return
	}
	a := agents.Agent{Name: name, Owner: b.Owner, Roles: b.Roles, Attrs: b.Attrs, Status: old.Status}
	if err := s.store.UpdateAgent(r.Context(), a); err != nil {
		storeError(w, err)
		return
	}
	if !s.recorded(w, r, "agent.update", map[string]any{"agent": name, "owner": a.Owner, "roles": a.Roles, "attrs": a.Attrs}) {
		return
	}
	s.getAgentStatus(w, r, name, http.StatusOK)
}

func (s *Server) setAgentStatus(status string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if err := s.store.SetAgentStatus(r.Context(), name, status); err != nil {
			storeError(w, err)
			return
		}
		if !s.recorded(w, r, "agent.status", map[string]any{"agent": name, "status": status}) {
			return
		}
		s.getAgentStatus(w, r, name, http.StatusOK)
	}
}

func (s *Server) addAgentKey(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Key string `json:"key"`
	}
	if !decode(w, r, 4<<10, &b) {
		return
	}
	pub, err := agents.ParsePublic(b.Key)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	name := r.PathValue("name")
	kid, err := s.store.AddAgentKey(r.Context(), name, pub)
	if err != nil {
		storeError(w, err)
		return
	}
	if !s.recorded(w, r, "agent.key.add", map[string]any{"agent": name, "kid": kid}) {
		return
	}
	reply(w, http.StatusCreated, map[string]string{"agent": name, "kid": kid})
}

func (s *Server) removeAgentKey(w http.ResponseWriter, r *http.Request) {
	name, kid := r.PathValue("name"), r.PathValue("kid")
	if err := s.store.RemoveAgentKey(r.Context(), name, kid); err != nil {
		storeError(w, err)
		return
	}
	if !s.recorded(w, r, "agent.key.remove", map[string]any{"agent": name, "kid": kid}) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
