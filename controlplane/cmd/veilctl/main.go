// veilctl drives the VEIL Shield control plane.
//
//	veilctl policy check veil-policy.toml      # check it here, change nothing
//	veilctl policy push veil-policy.toml -note "block deletes"
//	veilctl policy list
//	veilctl policy show [VERSION]
//	veilctl policy activate VERSION            # roll back, or forward
//	veilctl planes
//	veilctl audit -kind mcp -action blocked -since 24h
//	veilctl dryrun veil-policy.toml -since 24h
//
// With AgentShield on, see the commands in shield.go: agents, keys, tokens,
// the authorization policy, approvals and the decision log.
//
// The control plane's address and admin token come from VEILCTL_URL
// (default http://127.0.0.1:8790) and VEILCTL_TOKEN.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	dryrunReport "github.com/Vasant18/veil/controlplane/dryrun"
	"github.com/Vasant18/veil/controlplane/policy"
	"github.com/Vasant18/veil/controlplane/store"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		report(os.Stderr, err)
		os.Exit(1)
	}
}

// report prints why a command failed, which may quote the control plane.
func report(w io.Writer, err error) {
	fmt.Fprintln(&cleanWriter{w: w}, "veilctl:", err)
}

const usage = `usage: veilctl policy check|push|list|show|activate ... | planes | audit [flags] | dryrun FILE [flags]
       veilctl agent ... | token revoke | issuer ... | authz ...
       veilctl approvals [REQUEST -page N] | approve | deny | decisions ...
       (the last two lines are AgentShield; veilctl agent for the list)`

type client struct {
	base  string
	token string
}

func newClient() (*client, error) {
	base := os.Getenv("VEILCTL_URL")
	if base == "" {
		base = "http://127.0.0.1:8790"
	}
	token := os.Getenv("VEILCTL_TOKEN")
	if token == "" {
		return nil, errors.New("set VEILCTL_TOKEN to the control plane's admin token")
	}
	return &client{strings.TrimRight(base, "/"), token}, nil
}

func (c *client) do(method, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequest(method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(out, &e) == nil && e.Error != "" {
			return nil, errors.New(clean(e.Error))
		}
		return nil, fmt.Errorf("%s %s: %s", method, path, clean(resp.Status))
	}
	return out, nil
}

func run(args []string, out io.Writer) (err error) {
	// Whatever a command prints, or says when it fails, may hold words the
	// control plane sent: they reach the terminal only through here.
	out = &cleanWriter{w: out}
	defer func() {
		if err != nil {
			err = errors.New(text(err.Error()))
		}
	}()
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "version", "-version", "--version":
		fmt.Fprintln(out, versionLine())
		return nil
	case "policy":
		if len(args) < 2 {
			return errors.New(usage)
		}
		return policyCmd(args[1], args[2:], out)
	case "planes":
		return planes(out)
	case "audit":
		if len(args) == 2 && args[1] == "claimed" {
			return claimedCmd(out)
		}
		return audit(args[1:], out)
	case "dryrun":
		return dryrun(args[1:], out)
	case "agent":
		return agentCmd(args[1:], out)
	case "token":
		return tokenCmd(args[1:], out)
	case "issuer":
		return issuerCmd(args[1:], out)
	case "authz":
		return authzCmd(args[1:], out)
	case "approvals":
		return approvalsCmd(args[1:], out)
	case "approve", "deny":
		return answerCmd(args[0], args[1:], out)
	case "decisions":
		return decisionsCmd(args[1:], out)
	}
	return errors.New(usage)
}

func policyCmd(sub string, args []string, out io.Writer) error {
	switch sub {
	case "check":
		if len(args) != 1 {
			return errors.New("usage: veilctl policy check FILE")
		}
		text, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		p, err := policy.Parse(text)
		if err != nil {
			return fmt.Errorf("%s:\n%w", args[0], err)
		}
		normal, _ := p.Normal()
		fmt.Fprintf(out, "%s: ok (%s)\n", args[0], policy.Hash(normal))
		return nil
	case "push":
		fs := flag.NewFlagSet("push", flag.ContinueOnError)
		note := fs.String("note", "", "why: kept with the version")
		file, err := fileArg(fs, args)
		if err != nil {
			return err
		}
		text, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if _, err := policy.Parse(text); err != nil {
			return fmt.Errorf("%s:\n%w", file, err)
		}
		c, err := newClient()
		if err != nil {
			return err
		}
		body, err := c.do("POST", "/v1/policies?activate=1&note="+url.QueryEscape(*note), text)
		if err != nil {
			return err
		}
		var r struct {
			Version int64
			Hash    string
		}
		json.Unmarshal(body, &r)
		fmt.Fprintf(out, "version %d (%s) is active\n", r.Version, clean(r.Hash))
		return nil
	case "list":
		c, err := newClient()
		if err != nil {
			return err
		}
		body, err := c.do("GET", "/v1/policies", nil)
		if err != nil {
			return err
		}
		var list []store.Policy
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
		c, err := newClient()
		if err != nil {
			return err
		}
		body, err := c.do("GET", "/v1/policies/"+url.PathEscape(version), nil)
		if err != nil {
			return err
		}
		var p store.Policy
		if err := json.Unmarshal(body, &p); err != nil {
			return err
		}
		return document(out, fmt.Sprintf("# version %d (%s), %s %s\n%s", p.Version, clean(p.Hash), when(p.CreatedMs), clean(p.Note), p.Body))
	case "activate":
		if len(args) != 1 {
			return errors.New("usage: veilctl policy activate VERSION")
		}
		c, err := newClient()
		if err != nil {
			return err
		}
		if _, err := c.do("POST", "/v1/policies/"+url.PathEscape(args[0])+"/activate", nil); err != nil {
			return err
		}
		fmt.Fprintf(out, "version %s is active\n", args[0])
		return nil
	}
	return errors.New(usage)
}

// fileArg parses flags that may come before or after the one file argument.
func fileArg(fs *flag.FlagSet, args []string) (string, error) {
	var file string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return "", err
		}
		args = fs.Args()
		if len(args) > 0 {
			if file != "" {
				return "", fmt.Errorf("one file, not %q and %q", file, args[0])
			}
			file, args = args[0], args[1:]
		}
	}
	if file == "" {
		return "", fmt.Errorf("usage: veilctl %s FILE", fs.Name())
	}
	return file, nil
}

// clean makes text safe for a terminal: what a data plane sends (a tool's
// name, a model, an error) could otherwise carry control sequences.

func when(ms int64) string {
	if ms == 0 {
		return "never"
	}
	return time.UnixMilli(ms).Format("2006-01-02 15:04:05")
}

func planes(out io.Writer) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	body, err := c.do("GET", "/v1/planes", nil)
	if err != nil {
		return err
	}
	var list []store.Plane
	if err := json.Unmarshal(body, &list); err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PLANE\tVERSION\tSTATE\tLAST SEEN")
	for _, p := range list {
		state := "applied"
		switch {
		case p.Version == 0:
			state = "waiting"
		case !p.OK:
			state = "REFUSED: " + clean(p.Error)
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", clean(p.Name), p.Version, state, when(p.SeenMs))
	}
	return w.Flush()
}

func audit(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	plane := fs.String("plane", "", "only this data plane")
	kind := fs.String("kind", "", "http or mcp")
	action := fs.String("action", "", "only this action, e.g. redacted, blocked")
	since := fs.Duration("since", 24*time.Hour, "how far back")
	limit := fs.Int("limit", 100, "at most this many lines, the newest")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	q := url.Values{"plane": {*plane}, "kind": {*kind}, "action": {*action},
		"since_ms": {fmt.Sprint(time.Now().Add(-*since).UnixMilli())}, "limit": {fmt.Sprint(*limit)}}
	body, err := c.do("GET", "/v1/audit?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	return document(out, string(body))
}

func dryrun(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("dryrun", flag.ContinueOnError)
	since := fs.Duration("since", 24*time.Hour, "replay audit from this far back")
	plane := fs.String("plane", "", "only this data plane's traffic")
	file, err := fileArg(fs, args)
	if err != nil {
		return err
	}
	text, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	q := url.Values{"since_ms": {fmt.Sprint(time.Now().Add(-*since).UnixMilli())}, "plane": {*plane}}
	body, err := c.do("POST", "/v1/dryrun?"+q.Encode(), text)
	if err != nil {
		return err
	}
	var r dryrunReport.Report
	if err := json.Unmarshal(body, &r); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s, against %d records from the last %s:\n\n", file, r.Records, *since)
	fmt.Fprintf(out, "  model API calls  %d: %d newly refused, %d newly redacted, %d no longer redacted\n",
		r.HTTP.Requests, r.HTTP.NewlyRefused, r.HTTP.NewlyRedacted, r.HTTP.NoLongerRedacted)
	fmt.Fprintf(out, "  MCP tool calls   %d: %d newly blocked, %d no longer blocked, %d cannot tell\n",
		r.MCP.ToolCalls, r.MCP.NewlyBlocked, r.MCP.NoLongerBlocked, r.MCP.CannotTell)
	for rule, n := range r.MCP.ByRule {
		fmt.Fprintf(out, "      %d by %s\n", n, quoted(rule))
	}
	if r.MCP.CannotTell > 0 {
		fmt.Fprintln(out, "      (rules that read args need the calls' arguments: set [mcp] record_args = true)")
	}
	if len(r.Examples) > 0 {
		fmt.Fprintln(out, "\nfor example:")
		for _, e := range r.Examples {
			fmt.Fprintf(out, "  %s  %s\n", when(e.TsMs), clean(e.What))
		}
	}
	fmt.Fprintln(out, "\nnot replayed:")
	for _, u := range r.Unchecked {
		fmt.Fprintf(out, "  - %s\n", clean(u))
	}
	return nil
}
