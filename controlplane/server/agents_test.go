package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/Vasant18/veil/controlplane/agents"
)

func TestOnlyTheAdminManagesAgents(t *testing.T) {
	ts := start(t)
	_, pub, _ := agents.GenerateKey()
	body := fmt.Sprintf(`{"name":"finance-agent","owner":"alice","roles":["finance-reader"],"attrs":{"env":"prod"},"keys":[%q]}`, agents.EncodePublic(pub))
	if code, _ := call(t, ts, planeToken, "POST", "/v1/agents", body); code != http.StatusUnauthorized {
		t.Fatalf("a plane token registered an agent: %d", code)
	}
	code, out := call(t, ts, adminToken, "POST", "/v1/agents", body)
	if code != http.StatusCreated {
		t.Fatalf("%d %s", code, out)
	}
	var a agents.Agent
	json.Unmarshal([]byte(out), &a)
	if a.Status != agents.Active || len(a.Keys) != 1 || a.Keys[0].ID != agents.KeyID(pub) {
		t.Fatalf("%+v", a)
	}
	if code, _ := call(t, ts, adminToken, "POST", "/v1/agents", body); code != http.StatusConflict {
		t.Fatalf("the same agent twice: %d", code)
	}
	if code, _ := call(t, ts, adminToken, "POST", "/v1/agents", `{"name":"b","owner":"alice","keys":["AAAA"]}`); code != http.StatusBadRequest {
		t.Fatalf("a bad key: %d", code)
	}
	if code, _ := call(t, ts, adminToken, "POST", "/v1/agents", `{"name":"b","owner":"alice","extra":1}`); code != http.StatusBadRequest {
		t.Fatalf("an unknown field: %d", code)
	}
	if code, out := call(t, ts, adminToken, "POST", "/v1/agents/finance-agent/disable", ""); code != 200 || !json.Valid([]byte(out)) {
		t.Fatalf("disable: %d %s", code, out)
	}
	_, out = call(t, ts, adminToken, "GET", "/v1/agents/finance-agent", "")
	json.Unmarshal([]byte(out), &a)
	if a.Status != agents.Disabled {
		t.Fatalf("still %s", a.Status)
	}
	if code, _ := call(t, ts, adminToken, "POST", "/v1/agents/finance-agent", `{"owner":"bob","roles":["auditor"]}`); code != 200 {
		t.Fatalf("update: %d", code)
	}
	_, out = call(t, ts, adminToken, "GET", "/v1/agents/finance-agent", "")
	json.Unmarshal([]byte(out), &a)
	if a.Owner != "bob" || a.Status != agents.Disabled || len(a.Keys) != 1 {
		t.Fatalf("an update changed the wrong things: %+v", a)
	}
	_, pub2, _ := agents.GenerateKey()
	if code, _ := call(t, ts, adminToken, "POST", "/v1/agents/finance-agent/keys", fmt.Sprintf(`{"key":%q}`, agents.EncodePublic(pub2))); code != http.StatusCreated {
		t.Fatalf("add key: %d", code)
	}
	if code, _ := call(t, ts, adminToken, "DELETE", "/v1/agents/finance-agent/keys/"+agents.KeyID(pub), ""); code != http.StatusNoContent {
		t.Fatalf("remove key: %d", code)
	}
	if code, _ := call(t, ts, adminToken, "GET", "/v1/agents/nobody", ""); code != http.StatusNotFound {
		t.Fatalf("an unknown agent: %d", code)
	}
}
