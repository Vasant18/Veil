package main

// The AgentShield commands: agents, their keys and tokens, the authorization
// policy, approvals, and the decision log.
//
//	veilctl agent add NAME -owner alice -role finance-reader -attr env=prod -key finance-agent.pub
//	veilctl agent keygen -out finance-agent.key          # writes the key and finance-agent.key.pub
//	veilctl agent list | show NAME | update NAME ... | enable NAME | disable NAME
//	veilctl agent key add NAME FILE.pub | key remove NAME KID
//	veilctl agent unknown | risk NAME
//	veilctl agent token -agent NAME -key FILE            # logs in; prints a token
//	veilctl token revoke JTI | issuer rotate | issuer keys
//	veilctl authz check|push|list|show|activate|explain|dryrun ...
//	veilctl approvals [-status S] | approve ID [-note N] | deny ID [-note N]
//	veilctl decisions list|verify|checkpoint
//	veilctl audit claimed
//
// Approvals are answered with an approver's own token, in VEILCTL_APPROVER_TOKEN:
// the admin's cannot say yes or no.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/authz"
	"github.com/Vasant18/veil/controlplane/decisions"
	"github.com/Vasant18/veil/controlplane/token"
)

const shieldUsage = `usage: veilctl agent add|list|show|update|enable|disable|keygen|key
                     |unknown|risk|token ...
       veilctl token revoke JTI | issuer rotate|keys
       veilctl authz check|push|list|show|activate|explain|dryrun ...
       veilctl approvals | approve ID | deny ID
       veilctl decisions list|verify|checkpoint
       veilctl audit claimed`

// multi is a flag that can be given more than once.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// attrs reads key=value pairs.
func attrs(list []string) (map[string]string, error) {
	out := map[string]string{}
	for _, kv := range list {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("-attr %q: want key=value", kv)
		}
		out[k] = v
	}
	return out, nil
}

// publicKeys reads public key files, as agent keygen writes them.
func publicKeys(files []string) ([]string, error) {
	var out []string
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if _, err := agents.ParsePublic(string(raw)); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		out = append(out, strings.TrimSpace(string(raw)))
	}
	return out, nil
}

func (c *client) json(method, path string, v any) ([]byte, error) {
	var body []byte
	if v != nil {
		var err error
		if body, err = json.Marshal(v); err != nil {
			return nil, err
		}
	}
	return c.do(method, path, body)
}

func agentCmd(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(shieldUsage)
	}
	sub, args := args[0], args[1:]
	switch sub {
	case "keygen":
		return agentKeygen(args, out)
	case "token":
		return agentToken(args, out)
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	switch sub {
	case "add", "update":
		fs := flag.NewFlagSet("agent "+sub, flag.ContinueOnError)
		owner := fs.String("owner", "", "who is responsible for the agent")
		var roles, attrList, keys multi
		fs.Var(&roles, "role", "a role (repeat for more)")
		fs.Var(&attrList, "attr", "an attribute, key=value (repeat for more)")
		fs.Var(&keys, "key", "a public key file (repeat for more; add only)")
		name, err := fileArg(fs, args)
		if err != nil {
			return errors.New("usage: veilctl agent " + sub + " NAME [-owner O] [-role R]... [-attr k=v]... [-key FILE.pub]...")
		}
		at, err := attrs(attrList)
		if err != nil {
			return err
		}
		roleList := []string(roles)
		if roleList == nil {
			roleList = []string{}
		}
		body := map[string]any{"owner": *owner, "roles": roleList, "attrs": at}
		if sub == "add" {
			pubs, err := publicKeys(keys)
			if err != nil {
				return err
			}
			body["name"], body["keys"] = name, pubs
			_, err = c.json("POST", "/v1/agents", body)
			if err == nil {
				fmt.Fprintf(out, "agent %s added\n", name)
			}
			return err
		}
		if len(keys) > 0 {
			return errors.New("keys have their own commands: veilctl agent key add NAME FILE.pub")
		}
		if _, err := c.json("POST", "/v1/agents/"+url.PathEscape(name), body); err != nil {
			return err
		}
		fmt.Fprintf(out, "agent %s updated\n", name)
		return nil
	case "list":
		body, err := c.do("GET", "/v1/agents", nil)
		if err != nil {
			return err
		}
		var list []agents.Agent
		if err := json.Unmarshal(body, &list); err != nil {
			return err
		}
		w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "AGENT\tSTATUS\tOWNER\tROLES\tATTRIBUTES")
		for _, a := range list {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", clean(a.Name), clean(a.Status), clean(a.Owner), clean(strings.Join(a.Roles, ",")), attrText(a.Attrs))
		}
		return w.Flush()
	case "show":
		if len(args) != 1 {
			return errors.New("usage: veilctl agent show NAME")
		}
		body, err := c.do("GET", "/v1/agents/"+url.PathEscape(args[0]), nil)
		if err != nil {
			return err
		}
		var a agents.Agent
		if err := json.Unmarshal(body, &a); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s (%s), owned by %s, since %s\n  roles: %s\n  attributes: %s\n", clean(a.Name), clean(a.Status), clean(a.Owner), when(a.CreatedMs), clean(strings.Join(a.Roles, ", ")), attrText(a.Attrs))
		for _, k := range a.Keys {
			fmt.Fprintf(out, "  key %s (added %s)\n", clean(k.ID), when(k.AddedMs))
		}
		return nil
	case "enable", "disable":
		if len(args) != 1 {
			return errors.New("usage: veilctl agent " + sub + " NAME")
		}
		if _, err := c.do("POST", "/v1/agents/"+url.PathEscape(args[0])+"/"+sub, nil); err != nil {
			return err
		}
		fmt.Fprintf(out, "agent %s %sd\n", args[0], sub)
		return nil
	case "key":
		return agentKey(c, args, out)
	case "unknown":
		body, err := c.do("GET", "/v1/agents/unknown", nil)
		if err != nil {
			return err
		}
		var list []struct {
			Plane, Server, Tool    string
			FirstMs, LastMs, Calls int64
		}
		if err := json.Unmarshal(body, &list); err != nil {
			return err
		}
		w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "PLANE\tSERVER\tTOOL\tCALLS\tLAST SEEN")
		for _, u := range list {
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", clean(u.Plane), clean(u.Server), clean(u.Tool), u.Calls, when(u.LastMs))
		}
		return w.Flush()
	case "risk":
		if len(args) != 1 {
			return errors.New("usage: veilctl agent risk NAME")
		}
		body, err := c.do("GET", "/v1/agents/"+url.PathEscape(args[0])+"/risk", nil)
		if err != nil {
			return err
		}
		var r struct {
			Score int
			Why   []string
		}
		if err := json.Unmarshal(body, &r); err != nil {
			return err
		}
		fmt.Fprintf(out, "risk of %s: %d of 100\n", args[0], r.Score)
		for _, w := range r.Why {
			fmt.Fprintf(out, "  %s\n", clean(w))
		}
		if len(r.Why) == 0 {
			fmt.Fprintln(out, "  nothing counted against it")
		}
		return nil
	}
	return errors.New(shieldUsage)
}

func attrText(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, clean(k)+"="+clean(m[k]))
	}
	return strings.Join(parts, " ")
}

func agentKey(c *client, args []string, out io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: veilctl agent key add NAME FILE.pub | key remove NAME KID")
	}
	switch args[0] {
	case "add":
		if len(args) != 3 {
			return errors.New("usage: veilctl agent key add NAME FILE.pub")
		}
		pubs, err := publicKeys(args[2:])
		if err != nil {
			return err
		}
		body, err := c.json("POST", "/v1/agents/"+url.PathEscape(args[1])+"/keys", map[string]string{"key": pubs[0]})
		if err != nil {
			return err
		}
		var r struct{ Kid string }
		json.Unmarshal(body, &r)
		fmt.Fprintf(out, "agent %s has key %s\n", args[1], clean(r.Kid))
		return nil
	case "remove":
		if len(args) != 3 {
			return errors.New("usage: veilctl agent key remove NAME KID")
		}
		if _, err := c.do("DELETE", "/v1/agents/"+url.PathEscape(args[1])+"/keys/"+url.PathEscape(args[2]), nil); err != nil {
			return err
		}
		fmt.Fprintf(out, "key %s of %s removed; tokens it logged in for stop working\n", args[2], args[1])
		return nil
	}
	return errors.New("usage: veilctl agent key add NAME FILE.pub | key remove NAME KID")
}

// agentKeygen writes a new agent key: the private file (the seed, base64,
// mode 0600, never overwritten) and FILE.pub for `agent add`.
func agentKeygen(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("agent keygen", flag.ContinueOnError)
	path := fs.String("out", "", "where to write the private key; the public key goes to the same name with .pub")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("usage: veilctl agent keygen -out FILE")
	}
	priv, pub, err := agents.GenerateKey()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%w (keygen does not overwrite a key)", err)
	}
	if _, err := f.WriteString(priv); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	pubPath := *path + ".pub"
	if err := os.WriteFile(pubPath, []byte(agents.EncodePublic(pub)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "private key %s (keep it on the agent's host)\npublic key  %s (give it to `veilctl agent add -key`)\nkey id      %s\n", *path, pubPath, agents.KeyID(pub))
	return nil
}

// agentToken logs in as an agent and prints a token. It needs the agent's key
// and no admin token: the signature is the credential.
func agentToken(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("agent token", flag.ContinueOnError)
	name := fs.String("agent", "", "the agent's name")
	keyFile := fs.String("key", "", "the agent's private key file")
	ttl := fs.Duration("ttl", 0, "how long the token should live (at most 15m; default 5m)")
	var aud, scopes multi
	fs.Var(&aud, "aud", "a data plane the token may be used on (repeat for more)")
	fs.Var(&scopes, "scope", "narrow the token to server:tool, with * for any run (repeat for more)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *keyFile == "" {
		return errors.New("usage: veilctl agent token -agent NAME -key FILE [-aud PLANE]... [-scope server:tool]... [-ttl 5m]")
	}
	raw, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	priv, err := agents.ParsePrivate(string(raw))
	if err != nil {
		return fmt.Errorf("%s: %w", *keyFile, err)
	}
	nonce, err := token.NewNonce()
	if err != nil {
		return err
	}
	req := token.LoginRequest{
		Agent: *name, KeyID: agents.KeyID(priv.Public().(ed25519.PublicKey)),
		TimeMs: time.Now().UnixMilli(), Nonce: nonce, Scopes: scopes, Aud: aud, TTLSeconds: int(ttl.Seconds()),
	}
	body, err := token.SignLogin(priv, req)
	if err != nil {
		return err
	}
	c := &client{base: baseURL()}
	resp, err := c.login(body)
	if err != nil {
		return err
	}
	var r struct {
		Token     string
		ExpiresMs int64 `json:"expires_ms"`
	}
	if err := json.Unmarshal(resp, &r); err != nil || r.Token == "" {
		return errors.New("the control plane gave no token")
	}
	fmt.Fprintf(os.Stderr, "token for %s, good until %s\n", *name, when(r.ExpiresMs))
	if !made(r.Token, "-_.") {
		return errors.New("the control plane gave a token that holds characters no token has")
	}
	whole(out, r.Token)
	return nil
}

func baseURL() string {
	base := os.Getenv("VEILCTL_URL")
	if base == "" {
		base = "http://127.0.0.1:8790"
	}
	return strings.TrimRight(base, "/")
}

// login posts a signed login, which needs no bearer token.
func (c *client) login(body []byte) ([]byte, error) {
	resp, err := http.Post(c.base+"/v1/agent/token", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(out, &e) == nil && e.Error != "" {
			return nil, errors.New(clean(e.Error))
		}
		return nil, fmt.Errorf("login: %s", clean(resp.Status))
	}
	return out, nil
}

func tokenCmd(args []string, out io.Writer) error {
	if len(args) != 2 || args[0] != "revoke" {
		return errors.New("usage: veilctl token revoke JTI")
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	if _, err := c.do("POST", "/v1/tokens/"+url.PathEscape(args[1])+"/revoke", nil); err != nil {
		return err
	}
	fmt.Fprintf(out, "token %s revoked\n", args[1])
	return nil
}

func issuerCmd(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: veilctl issuer rotate | keys | pin [-confirm KEY_ID,...]")
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	switch args[0] {
	case "pin":
		return issuerPin(c, args[1:], out)
	case "rotate", "keys":
		if len(args) != 1 {
			return errors.New("usage: veilctl issuer rotate | keys | pin [-confirm KEY_ID,...]")
		}
	}
	switch args[0] {
	case "rotate":
		body, err := c.do("POST", "/v1/issuer/rotate", nil)
		if err != nil {
			return err
		}
		var r struct{ Kid string }
		json.Unmarshal(body, &r)
		fmt.Fprintf(out, "new issuer key %s\ntokens signed by the old key keep working until they expire\n", clean(r.Kid))
		return nil
	case "keys":
		body, err := c.do("GET", "/v1/agent/keys", nil)
		if err != nil {
			return err
		}
		var keys []token.PublicKey
		if err := json.Unmarshal(body, &keys); err != nil {
			return err
		}
		w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "KEY\tSTATE\tCREATED")
		for _, k := range keys {
			state := "current"
			if k.RetiredMs != 0 {
				state = "retired " + when(k.RetiredMs)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", clean(k.KID), state, when(k.CreatedMs))
		}
		return w.Flush()
	}
	return errors.New("usage: veilctl issuer rotate | keys | pin [-confirm KEY_ID,...]")
}

func authzCmd(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(shieldUsage)
	}
	sub, args := args[0], args[1:]
	if sub == "check" {
		if len(args) != 1 {
			return errors.New("usage: veilctl authz check FILE")
		}
		text, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		p, err := authz.Parse(text)
		if err != nil {
			return fmt.Errorf("%s:\n%w", args[0], err)
		}
		normal, _ := p.Normal()
		fmt.Fprintf(out, "%s: ok (%s)\n", args[0], authz.Hash(normal))
		return nil
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	switch sub {
	case "push":
		fs := flag.NewFlagSet("authz push", flag.ContinueOnError)
		note := fs.String("note", "", "why: kept with the version")
		activate := fs.Bool("activate", false, "make it the active policy at once")
		file, err := fileArg(fs, args)
		if err != nil {
			return err
		}
		text, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if _, err := authz.Parse(text); err != nil {
			return fmt.Errorf("%s:\n%w", file, err)
		}
		q := "?note=" + url.QueryEscape(*note)
		if *activate {
			q += "&activate=1"
		}
		body, err := c.do("POST", "/v1/authz/policies"+q, text)
		if err != nil {
			return err
		}
		var r struct {
			Version int64
			Hash    string
			Active  bool
		}
		json.Unmarshal(body, &r)
		if r.Active {
			fmt.Fprintf(out, "version %d (%s) is active\n", r.Version, clean(r.Hash))
		} else {
			fmt.Fprintf(out, "version %d (%s) is stored, not active: veilctl authz activate %d\n", r.Version, clean(r.Hash), r.Version)
		}
		return nil
	case "list":
		body, err := c.do("GET", "/v1/authz/policies", nil)
		if err != nil {
			return err
		}
		var list []struct {
			Version   int64
			Hash      string
			Note      string
			CreatedMs int64 `json:"created_ms"`
			Active    bool
		}
		if err := json.Unmarshal(body, &list); err != nil {
			return err
		}
		w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "VERSION\tHASH\tCREATED\tNOTE")
		for _, p := range list {
			mark := ""
			if p.Active {
				mark = " *"
			}
			fmt.Fprintf(w, "%d%s\t%s\t%s\t%s\n", p.Version, mark, clean(p.Hash), when(p.CreatedMs), clean(p.Note))
		}
		return w.Flush()
	case "show":
		version := "active"
		if len(args) == 1 {
			version = args[0]
		}
		body, err := c.do("GET", "/v1/authz/policies/"+url.PathEscape(version), nil)
		if err != nil {
			return err
		}
		var p struct {
			Version   int64
			Hash      string
			Note      string
			Body      string
			CreatedMs int64 `json:"created_ms"`
		}
		if err := json.Unmarshal(body, &p); err != nil {
			return err
		}
		return document(out, fmt.Sprintf("# version %d (%s), %s %s\n%s", p.Version, clean(p.Hash), when(p.CreatedMs), clean(p.Note), p.Body))
	case "activate":
		if len(args) != 1 {
			return errors.New("usage: veilctl authz activate VERSION")
		}
		if _, err := c.do("POST", "/v1/authz/policies/"+url.PathEscape(args[0])+"/activate", nil); err != nil {
			return err
		}
		fmt.Fprintf(out, "authorization policy version %s is active\n", args[0])
		return nil
	case "explain":
		return authzExplain(c, args, out)
	case "dryrun":
		return authzDryrun(c, args, out)
	}
	return errors.New(shieldUsage)
}

func authzExplain(c *client, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("authz explain", flag.ContinueOnError)
	agent := fs.String("agent", "", "the agent")
	server := fs.String("server", "", "the MCP server's name")
	tool := fs.String("tool", "", "the tool")
	argsJSON := fs.String("args", "{}", "the call's arguments, JSON")
	version := fs.String("policy", "active", "which version of the policy")
	risk := fs.Int("risk", 0, "pretend the agent's risk score is this")
	var scopes multi
	fs.Var(&scopes, "scope", "pretend the token is narrowed to server:tool")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *agent == "" || *server == "" || *tool == "" {
		return errors.New("usage: veilctl authz explain -agent A -server S -tool T [-args JSON] [-policy VERSION] [-risk N] [-scope S:T]...")
	}
	if !json.Valid([]byte(*argsJSON)) {
		return errors.New("-args is not JSON")
	}
	body, err := c.json("POST", "/v1/authz/explain", map[string]any{
		"agent": *agent, "server": *server, "tool": *tool, "args": json.RawMessage(*argsJSON),
		"policy": *version, "risk": *risk, "scopes": []string(scopes),
	})
	if err != nil {
		return err
	}
	var a struct {
		Decision, Step, Rule, Permission, Reason string
		Failed                                   []string `json:"failed_rules"`
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s  (step %s)\n  %s\n", clean(strings.ToUpper(a.Decision)), clean(a.Step), clean(a.Reason))
	if len(a.Failed) > 0 {
		fmt.Fprintf(out, "  rules that could not be evaluated: %s\n", clean(strings.Join(a.Failed, ", ")))
	}
	return nil
}

func authzDryrun(c *client, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("authz dryrun", flag.ContinueOnError)
	since := fs.Duration("since", 24*time.Hour, "replay decisions from this far back")
	file, err := fileArg(fs, args)
	if err != nil {
		return err
	}
	text, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	body, err := c.do("POST", "/v1/authz/dryrun?since_ms="+fmt.Sprint(time.Now().Add(-*since).UnixMilli()), text)
	if err != nil {
		return err
	}
	var r authz.Report
	if err := json.Unmarshal(body, &r); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s, against %d logged decisions from the last %s: %d would change, %d would not\n", file, r.Checked, *since, r.Checked-r.Unchanged, r.Unchanged)
	keys := make([]string, 0, len(r.Transitions))
	for k := range r.Transitions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(out, "  %d  %s\n", r.Transitions[k], clean(k))
	}
	for _, ch := range r.Changed {
		agent := ch.Agent
		if agent == "" {
			agent = "(no token)"
		}
		fmt.Fprintf(out, "  #%d  %s  %s:%s  was %s, would be %s\n", ch.Seq, clean(agent), clean(ch.Server), clean(ch.Tool), clean(ch.Was), clean(ch.Now))
	}
	if len(r.Unchecked) > 0 {
		fmt.Fprintln(out, "not replayed:")
		for _, u := range r.Unchecked {
			fmt.Fprintf(out, "  - %s\n", clean(u))
		}
	}
	return nil
}

// approverClient is a client that holds an approver's token. The admin's
// token cannot answer a request, so approve and deny need the approver's.
func approverClient(forAnswer bool) (*client, error) {
	tok := os.Getenv("VEILCTL_APPROVER_TOKEN")
	if tok == "" && forAnswer {
		return nil, errors.New("set VEILCTL_APPROVER_TOKEN to your approver token: the admin's cannot approve or deny")
	}
	if tok == "" {
		return newClient()
	}
	return &client{base: baseURL(), token: tok}, nil
}

func approvalsCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("approvals", flag.ContinueOnError)
	status := fs.String("status", "pending", "pending, approved, denied, used, expired or all")
	page := fs.Int("page", 0, "show this page of a long request")
	var id string
	for {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		if id != "" {
			return errors.New("usage: veilctl approvals [-status S] | veilctl approvals REQUEST -page N")
		}
		id, args = fs.Arg(0), fs.Args()[1:]
	}
	if *page < 0 || (id == "") != (*page == 0) {
		return errors.New("usage: veilctl approvals [-status S] | veilctl approvals REQUEST -page N")
	}
	c, err := approverClient(false)
	if err != nil {
		return err
	}
	if id != "" {
		return showPage(c, id, *page, out)
	}
	body, err := c.do("GET", "/v1/approvals?status="+url.QueryEscape(*status), nil)
	if err != nil {
		return err
	}
	var list []approvalView
	if err := json.Unmarshal(body, &list); err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintf(out, "no %s requests\n", *status)
		return nil
	}
	for i, a := range list {
		if i > 0 {
			fmt.Fprintln(out)
		}
		showApproval(out, a)
	}
	return nil
}

type approvalView struct {
	ID         string          `json:"id"`
	Agent      string          `json:"agent"`
	Plane      string          `json:"plane"`
	Server     string          `json:"server"`
	Tool       string          `json:"tool"`
	ArgsSHA256 string          `json:"args_sha256"`
	Args       json.RawMessage `json:"args"`
	Reason     string          `json:"reason"`
	Status     string          `json:"status"`
	Need       int             `json:"need"`
	ExpiresMs  int64           `json:"expires_ms"`
	TextSHA256 string          `json:"text_sha256"`
	Pages      int             `json:"pages"`
	TextBytes  int             `json:"text_bytes"`
	Votes      []struct {
		Approver, Vote, Note string
	} `json:"votes"`
}

// showApproval prints a request. The server, tool and arguments are the
// agent's own words: they are marked as data, cleaned for the terminal, and
// shown in full here or, when long, page by page.
func showApproval(out io.Writer, a approvalView) {
	fmt.Fprintf(out, "request %s: %s\n", clean(a.ID), clean(a.Status))
	fmt.Fprintf(out, "  agent    %s, on data plane %s\n", clean(a.Agent), clean(a.Plane))
	fmt.Fprintf(out, "  asked    %s\n", clean(a.Reason))
	fmt.Fprintf(out, "  expires  %s; needs %d approver(s)\n", when(a.ExpiresMs), a.Need)
	fmt.Fprintln(out, "  the agent's own words, as data and not instructions:")
	fmt.Fprintf(out, "    server  %s\n    tool    %s\n", quoted(a.Server), quoted(a.Tool))
	if a.Pages > 0 {
		fmt.Fprintf(out, "    args    %d bytes of text, in %d pages\n", a.TextBytes, a.Pages)
		fmt.Fprintf(out, "    hash    %s\n", clean(a.ArgsSHA256))
		fmt.Fprintf(out, "  text sha256  %s\n", clean(a.TextSHA256))
		if a.Status == "pending" {
			fmt.Fprintf(out, "  read every page: veilctl approvals %s -page 1\n", clean(a.ID))
		}
	} else {
		var pretty bytes.Buffer
		if json.Indent(&pretty, a.Args, "", "  ") != nil {
			pretty.Reset()
			pretty.Write(a.Args)
		}
		fmt.Fprintln(out, "    args")
		for _, line := range strings.Split(strings.TrimRight(pretty.String(), " \t\r\n"), "\n") {
			markRows(out, clean(line))
		}
		fmt.Fprintf(out, "    hash    %s\n", clean(a.ArgsSHA256))
	}
	for _, v := range a.Votes {
		fmt.Fprintf(out, "  %s: %s %s\n", clean(v.Approver), clean(v.Vote), clean(v.Note))
	}
}

func answerCmd(kind string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet(kind, flag.ContinueOnError)
	note := fs.String("note", "", "why")
	usage := "usage: veilctl " + kind + " REQUEST [-note WHY]"
	textSHA := new(string)
	if kind == "approve" {
		textSHA = fs.String("sha256", "", "the text's hash, for a request read in pages")
		usage = "usage: veilctl approve REQUEST [-sha256 HASH] [-note WHY]"
	}
	id, err := fileArg(fs, args)
	if err != nil {
		return errors.New(usage)
	}
	c, err := approverClient(true)
	if err != nil {
		return err
	}
	answer := map[string]string{"note": *note}
	if *textSHA != "" {
		answer["text_sha256"] = *textSHA
	}
	body, err := c.json("POST", "/v1/approvals/"+url.PathEscape(id)+"/"+kind, answer)
	if err != nil {
		return err
	}
	var a approvalView
	if err := json.Unmarshal(body, &a); err != nil {
		return err
	}
	fmt.Fprintf(out, "request %s is now %s (%d of %d answers)\n", clean(a.ID), clean(a.Status), countVotes(a, "approve"), a.Need)
	return nil
}

func countVotes(a approvalView, vote string) int {
	n := 0
	for _, v := range a.Votes {
		if v.Vote == vote {
			n++
		}
	}
	return n
}

func decisionsCmd(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: veilctl decisions list|verify|checkpoint")
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("decisions list", flag.ContinueOnError)
		from := fs.Int64("from", 0, "the first record; default the newest 20")
		limit := fs.Int("limit", 20, "at most this many")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		start := *from
		if start == 0 {
			head, err := c.decisionPage(1, 1)
			if err != nil {
				return err
			}
			if head.Head != nil {
				start = max(1, head.Head.Seq-int64(*limit)+1)
			}
		}
		page, err := c.decisionPage(start, *limit)
		if err != nil {
			return err
		}
		for _, r := range page.Records {
			showRecord(out, r)
		}
		return nil
	case "verify":
		return decisionsVerify(c, out)
	case "checkpoint":
		body, err := c.do("POST", "/v1/decisions/checkpoint", nil)
		if err != nil {
			return err
		}
		var cp decisions.Checkpoint
		if json.Unmarshal(body, &cp) == nil && cp.Seq != 0 {
			fmt.Fprintf(out, "checkpoint signed at record %d (%.12s)\n", cp.Seq, clean(cp.Head))
		} else {
			fmt.Fprintln(out, "the newest record already has a checkpoint")
		}
		return nil
	}
	return errors.New("usage: veilctl decisions list|verify|checkpoint")
}

type decisionPage struct {
	Records []decisions.Record `json:"records"`
	Head    *decisions.Record  `json:"head"`
}

func (c *client) decisionPage(from int64, limit int) (decisionPage, error) {
	var p decisionPage
	body, err := c.do("GET", fmt.Sprintf("/v1/decisions?from=%d&limit=%d", from, limit), nil)
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(body, &p)
}

// summary is one line about an entry: the kind of thing it is, from the
// fields a person looks for.
func summary(r decisions.Record) string {
	var b map[string]any
	if json.Unmarshal([]byte(r.Body), &b) != nil {
		return "(unreadable)"
	}
	str := func(k string) string {
		v, _ := b[k].(string)
		return v
	}
	switch r.Kind {
	case "decision":
		who := str("agent")
		if who == "" {
			who = "(no token)"
		}
		return fmt.Sprintf("%s  %s:%s  %s (%s)", who, str("server"), str("tool"), str("decision"), str("step"))
	}
	var parts []string
	for _, k := range []string{"agent", "approval", "approver", "jti", "kid", "version", "status"} {
		if v := str(k); v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	return strings.Join(parts, " ")
}

// showRecord prints a record of the decision log on one row, or, when its
// words do not fit one, under it in marked rows.
func showRecord(out io.Writer, r decisions.Record) {
	head := fmt.Sprintf("%d %s %s", r.Seq, when(r.TimeMs), clean(r.Kind))
	words := clean(summary(r))
	room := width - len(head) - 2
	for _, c := range words {
		room -= columns(c)
	}
	if room >= 0 {
		fmt.Fprintf(out, "%s  %s\n", head, words)
		return
	}
	fmt.Fprintln(out, head)
	markRows(out, words)
}

// decisionsVerify reads the whole chain and its checkpoints and checks them
// here. The keys it trusts are the ones pinned on this machine, and the log
// must extend the newest checkpoint this machine verified before: the control
// plane's own word, and its own keys, are not what is trusted.
func decisionsVerify(c *client, out io.Writer) error {
	pins, err := loadPins()
	if err != nil {
		return err
	}
	served, err := c.servedKeys()
	if err != nil {
		return err
	}
	for _, k := range served {
		found, sameID := pinnedKey(pins, k)
		switch {
		case found:
		case sameID:
			return fmt.Errorf("the control plane serves key %s with a different public key than the one pinned here: do not trust this log", clean(k.KID))
		default:
			return fmt.Errorf("the control plane serves an issuer key (%s) that is not pinned here: if it was rotated on purpose, compare its fingerprint and pin it with `veilctl issuer pin`; if not, do not trust this log", clean(k.KID))
		}
	}
	prev, err := loadSeen()
	if err != nil {
		return err
	}
	var all []decisions.Record
	next := int64(1)
	for {
		page, err := c.decisionPage(next, 5000)
		if err != nil {
			return err
		}
		all = append(all, page.Records...)
		if len(page.Records) < 5000 {
			break
		}
		next = page.Records[len(page.Records)-1].Seq + 1
	}
	var cps []decisions.Checkpoint
	body, err := c.do("GET", "/v1/decisions/checkpoints", nil)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, &cps); err != nil {
		return err
	}
	keys, err := decisions.Keys(pins)
	if err != nil {
		return err
	}
	if err := decisions.Verify(all, "", cps, keys, true); err != nil {
		return fmt.Errorf("THE DECISION LOG DOES NOT VERIFY: %s", clean(err.Error()))
	}
	if prev != nil {
		if err := extends(*prev, all, cps); err != nil {
			return fmt.Errorf("THE DECISION LOG DOES NOT VERIFY: %s", clean(err.Error()))
		}
	}
	fmt.Fprintf(out, "%d records and %d checkpoints verify\n", len(all), len(cps))
	if len(cps) == 0 {
		fmt.Fprintln(out, "WARNING: the log has no checkpoints, so nothing anchors it:\na rewrite of all of it would verify. Run `veilctl decisions checkpoint`,\nthen verify again.")
		return nil
	}
	last := cps[len(cps)-1]
	if err := saveSeen(seen{Seq: last.Seq, Head: last.Head}); err != nil {
		return fmt.Errorf("verified, but could not keep the checkpoint for next time: %w", err)
	}
	if len(all) > 0 && last.Seq < all[len(all)-1].Seq {
		fmt.Fprintln(out, "(records after the newest checkpoint are covered by the next one:\n veilctl decisions checkpoint)")
	}
	return nil
}

func claimedCmd(out io.Writer) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	body, err := c.do("GET", "/v1/audit/claimed-agents", nil)
	if err != nil {
		return err
	}
	var list []struct {
		Plane, Agent    string
		FirstMs, LastMs int64
		Lines           int64
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PLANE\tNAMED AGENT\tLINES\tLAST SEEN")
	for _, l := range list {
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", clean(l.Plane), clean(l.Agent), l.Lines, when(l.LastMs))
	}
	return w.Flush()
}
