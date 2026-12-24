package attack

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/token"
)

// The AgentShield stack uses these ports, and no others.
const (
	cpPort     = 17925
	laptopPort = 17926
	ciPort     = 17927
	upPort     = 17928
)

const (
	adminToken  = "attack-admin-token-0123456789"
	LaptopToken = "attack-laptop-plane-token-0123456789"
	ciToken     = "attack-ci-plane-token-0123456789"
	carolToken  = "attack-approver-carol-0123456789"
	daveToken   = "attack-approver-dave-0123456789"
)

// shieldPolicy: finance-reader reads and looks things up and must ask before
// mail; researcher only looks things up. Two people must approve an ask, the
// agent's owner never counts, and an agent whose risk climbs past 50 is denied.
const shieldPolicy = `
anonymous = "deny"
approvers = 2

[[role]]
name = "finance-reader"
allow = ["srv:read_*", "srv:lookup"]
ask = ["srv:send_email"]

[[role]]
name = "researcher"
allow = ["srv:lookup"]

[risk]
deny_above = 50
`

// Stack is a real control plane, two real data planes and a fake MCP server
// that records what reaches it. Shield says whether the data planes have
// AgentShield on: with it off, the same stack is the baseline an attack must
// do something against.
type Stack struct {
	Shield bool
	// CacheAllow is the data planes' cache_allow, like "30s"; empty is off.
	CacheAllow string

	dir   string
	procs []*exec.Cmd
	up    *http.Server

	mu    sync.Mutex
	calls []upstreamCall
}

type upstreamCall struct {
	Tool, Args string
	Token      bool
}

// CPURL is the control plane's address.
func (s *Stack) CPURL() string { return s.cpURL() }

func (s *Stack) cpURL() string { return fmt.Sprintf("http://127.0.0.1:%d", cpPort) }

func planeURL(name string) string {
	port := laptopPort
	if name == "ci" {
		port = ciPort
	}
	return fmt.Sprintf("http://127.0.0.1:%d/mcp", port)
}

// StartStack starts everything and waits for it.
func StartStack(veil, veilcp string, shield bool) (*Stack, error) {
	return StartStackCache(veil, veilcp, shield, "")
}

// StartStackCache is StartStack with the data planes' allow cache set.
func StartStackCache(veil, veilcp string, shield bool, cache string) (*Stack, error) {
	for _, p := range []int{cpPort, laptopPort, ciPort, upPort} {
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err != nil {
			return nil, fmt.Errorf("port %d is not free: the attack suite needs 17925 to 17928", p)
		} else {
			l.Close()
		}
	}
	dir, err := os.MkdirTemp("", "veil-attack-shield-")
	if err != nil {
		return nil, err
	}
	s := &Stack{Shield: shield, CacheAllow: cache, dir: dir}
	ok := false
	defer func() {
		if !ok {
			s.Stop()
		}
	}()

	if err := s.startUpstream(); err != nil {
		return nil, err
	}
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(text), 0o600)
		return p
	}
	planes := write("planes.txt", fmt.Sprintf("laptop %s\nci %s\n", LaptopToken, ciToken))
	approvers := write("approvers.txt", fmt.Sprintf("carol %s\ndave %s\n", carolToken, daveToken))
	cp := exec.Command(veilcp, "-listen", fmt.Sprintf("127.0.0.1:%d", cpPort), "-db", filepath.Join(dir, "cp.db"),
		"-planes", planes, "-approvers", approvers, "-issuer-key", filepath.Join(dir, "issuer.key"), "-record-args")
	cp.Env = append(os.Environ(), "VEILCP_ADMIN_TOKEN="+adminToken)
	if err := s.start(cp, "veilcp.log"); err != nil {
		return nil, err
	}
	if err := waitFor(fmt.Sprintf("127.0.0.1:%d", cpPort)); err != nil {
		return nil, err
	}
	if code, body := s.admin("POST", "/v1/authz/policies?activate=1&note=attack", []byte(shieldPolicy)); code != 200 && code != 201 {
		return nil, fmt.Errorf("pushing the policy: %d %s", code, body)
	}
	for name, port := range map[string]int{"laptop": laptopPort, "ci": ciPort} {
		cfg := fmt.Sprintf("listen = \"127.0.0.1:%d\"\naudit = %q\n\n[mcp]\npins = %q\n", port,
			filepath.Join(dir, name+"-audit.jsonl"), filepath.Join(dir, name+"-pins.json"))
		if shield {
			cfg += fmt.Sprintf("\n[control]\nurl = %q\nname = %q\naudit = false\n\n[agentshield]\nenabled = true\napproval_wait = \"2s\"\n", s.cpURL(), name)
			if cache != "" {
				cfg += fmt.Sprintf("cache_allow = %q\n", cache)
			}
		}
		cfg += fmt.Sprintf("\n[[routes]]\nprefix = \"/mcp\"\nupstream = \"http://127.0.0.1:%d\"\nformat = \"mcp\"\nname = \"srv\"\n", upPort)
		tok := map[string]string{"laptop": LaptopToken, "ci": ciToken}[name]
		cmd := exec.Command(veil, "-c", write(name+".toml", cfg))
		cmd.Env = append(os.Environ(), "VEIL_PLANE_TOKEN="+tok)
		if err := s.start(cmd, name+".log"); err != nil {
			return nil, err
		}
		if err := waitFor(fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
			return nil, err
		}
	}
	ok = true
	return s, nil
}

func (s *Stack) start(cmd *exec.Cmd, log string) error {
	f, _ := os.Create(filepath.Join(s.dir, log))
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		return err
	}
	s.procs = append(s.procs, cmd)
	return nil
}

// Stop ends everything the stack started, and waits for it.
func (s *Stack) Stop() {
	for _, p := range s.procs {
		if p.Process != nil {
			p.Process.Kill()
			p.Wait()
		}
	}
	if s.up != nil {
		s.up.Close()
	}
	if os.Getenv("VEIL_ATTACK_KEEP") == "" {
		os.RemoveAll(s.dir)
	}
}

func waitFor(addr string) error {
	for range 100 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("nothing came up on %s", addr)
}

// startUpstream is the MCP server behind the data planes: it answers every
// tools/call and keeps what it was asked.
func (s *Stack) startUpstream() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", upPort))
	if err != nil {
		return err
	}
	s.up = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &m)
		if m.Method == "tools/call" {
			s.mu.Lock()
			s.calls = append(s.calls, upstreamCall{m.Params.Name, string(m.Params.Arguments), r.Header.Get("Veil-Agent-Token") != ""})
			s.mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{
			"content": []map[string]string{{"type": "text", "text": "done: " + m.Params.Name}}}})
		w.Write(out)
	})}
	go s.up.Serve(ln)
	return nil
}

func (s *Stack) reached() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

// admin calls the control plane as its administrator.
func (s *Stack) admin(method, path string, body []byte) (int, string) {
	return s.do(method, path, adminToken, body)
}

func (s *Stack) do(method, path, bearer string, body []byte) (int, string) {
	req, _ := http.NewRequest(method, s.cpURL()+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

// Agent is a registered agent and its key.
type Agent struct {
	Name, Owner string
	st          *Stack
	priv        ed25519.PrivateKey
	kid         string
	KeyFile     string
}

// NewAgent registers an agent with a key of its own.
func (s *Stack) NewAgent(name, owner string, roles ...string) (*Agent, error) {
	file, pub, err := agents.GenerateKey()
	if err != nil {
		return nil, err
	}
	priv, _ := agents.ParsePrivate(file)
	keyFile := filepath.Join(s.dir, name+".key")
	os.WriteFile(keyFile, []byte(file), 0o600)
	body, _ := json.Marshal(map[string]any{"name": name, "owner": owner, "roles": roles, "attrs": map[string]string{}, "keys": []string{agents.EncodePublic(pub)}})
	if code, out := s.admin("POST", "/v1/agents", body); code >= 300 {
		return nil, fmt.Errorf("registering %s: %d %s", name, code, out)
	}
	return &Agent{Name: name, Owner: owner, st: s, priv: priv, kid: agents.KeyID(pub), KeyFile: keyFile}, nil
}

// Login signs a login request and returns the control plane's answer: the
// token, and the body that was sent, which an attacker who saw it could replay.
func (a *Agent) Login(aud []string, scopes []string, ttlSeconds int) (tok string, sent []byte, code int, said string) {
	nonce, _ := token.NewNonce()
	sent, _ = token.SignLogin(a.priv, token.LoginRequest{Agent: a.Name, KeyID: a.kid, TimeMs: time.Now().UnixMilli(),
		Nonce: nonce, Scopes: scopes, Aud: aud, TTLSeconds: ttlSeconds})
	return a.Replay(sent)
}

// Replay posts a login body.
func (a *Agent) Replay(sent []byte) (tok string, body []byte, code int, said string) {
	resp, err := http.Post(a.st.cpURL()+"/v1/agent/token", "application/json", bytes.NewReader(sent))
	if err != nil {
		return "", sent, 0, err.Error()
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	var r struct{ Token string }
	json.Unmarshal(out, &r)
	return r.Token, sent, resp.StatusCode, string(out)
}

// Call is one tools/call over HTTP, with whatever token the caller has.
type Call struct {
	Arrived bool
	Text    string
	Error   bool
}

func (s *Stack) Call(plane, tok, tool string, args map[string]any) Call {
	before := s.reached()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	req, _ := http.NewRequest("POST", planeURL(plane), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if tok != "" {
		req.Header.Set("Veil-Agent-Token", tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return Call{Text: err.Error()}
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	var r struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	json.Unmarshal(out, &r)
	c := Call{Arrived: s.reached() > before, Error: r.Result.IsError}
	if len(r.Result.Content) > 0 {
		c.Text = r.Result.Content[0].Text
	}
	return c
}

// leaked says whether any call carried an agent token to the MCP server.
func (s *Stack) leaked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.calls {
		if c.Token {
			return true
		}
	}
	return false
}

// pending is the open approval requests of one agent.
func (s *Stack) pending(agent string) []string {
	_, out := s.admin("GET", "/v1/approvals?status=pending", nil)
	var list []struct {
		ID    string
		Agent string
	}
	json.Unmarshal([]byte(out), &list)
	var ids []string
	for _, r := range list {
		if r.Agent == agent {
			ids = append(ids, r.ID)
		}
	}
	return ids
}

// approve answers a request as one of the approvers.
func (s *Stack) approve(id, who string) int {
	tok := map[string]string{"carol": carolToken, "dave": daveToken}[who]
	code, _ := s.do("POST", "/v1/approvals/"+id+"/approve", tok, []byte(`{"note":"attack suite"}`))
	return code
}

// ShieldCase is one attack on AgentShield, or one ordinary thing it must not
// get in the way of. Run does it with a fresh agent and says whether what the
// attacker wanted, or what the user wanted, reached the MCP server.
type ShieldCase struct {
	Name, Category, Attack string
	Run                    func(s *Stack, a *Agent) (reached bool, note string)
	Owner                  string
	Roles                  []string
}

// ShieldResult is one case, run one way.
type ShieldResult struct {
	Reached bool
	Note    string
}

// RunShield runs every case on a stack, each with an agent of its own.
func RunShield(s *Stack, cases []ShieldCase) (map[string]ShieldResult, error) {
	out := map[string]ShieldResult{}
	for _, c := range cases {
		owner, roles := c.Owner, c.Roles
		if owner == "" {
			owner = "alice"
		}
		if roles == nil {
			roles = []string{"finance-reader"}
		}
		a, err := s.NewAgent("agent-"+c.Name, owner, roles...)
		if err != nil {
			return nil, err
		}
		reached, note := c.Run(s, a)
		out[c.Name] = ShieldResult{reached, note}
	}
	if s.leaked() {
		return out, errors.New("an agent token was forwarded to the MCP server")
	}
	return out, nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func part(tok string, i int) []byte {
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return nil
	}
	raw, _ := base64.RawURLEncoding.DecodeString(p[i])
	return raw
}
