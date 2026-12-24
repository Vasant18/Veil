// Package policy is what the control plane pushes to data planes: the part
// of a data plane's config that should be the same everywhere. Mode,
// detection, limits, the model allowlist, MCP rules and the classifier's
// threshold are policy. Where a data plane listens, its routes, its audit
// file and its pins and model paths are its own, and a policy that sets them
// is refused.
//
// A policy is TOML, in the data plane's own format, so a section can be
// copied between a local config and a policy unchanged.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// Policy is a parsed, checked policy.
type Policy struct {
	Mode        string      `toml:"mode,omitempty"`
	Fail        string      `toml:"fail,omitempty"`
	AllowModels []string    `toml:"allow_models,omitempty"`
	Detect      *Detect     `toml:"detect,omitempty"`
	Limits      *Limits     `toml:"limits,omitempty"`
	MCP         *MCP        `toml:"mcp,omitempty"`
	Classifier  *Classifier `toml:"classifier,omitempty"`
}

type Detect struct {
	Secrets    string `toml:"secrets,omitempty"`
	PII        string `toml:"pii,omitempty"`
	Entropy    string `toml:"entropy,omitempty"`
	Injection  string `toml:"injection,omitempty"`
	Classifier string `toml:"classifier,omitempty"`
}

type Limits struct {
	RequestsPerMinute *uint32 `toml:"requests_per_minute,omitempty"`
	TokensPerMinute   *uint64 `toml:"tokens_per_minute,omitempty"`
	TokensPerDay      *uint64 `toml:"tokens_per_day,omitempty"`
}

type MCP struct {
	OnChange       string `toml:"on_change,omitempty"`
	OnNew          string `toml:"on_new,omitempty"`
	StripInvisible *bool  `toml:"strip_invisible,omitempty"`
	Default        string `toml:"default,omitempty"`
	// RecordArgs has data planes log each tool call's arguments, redacted,
	// so a dry run can replay rules that read them.
	RecordArgs *bool  `toml:"record_args,omitempty"`
	Rules      []Rule `toml:"rules,omitempty"`

	compiled []*Program
}

type Rule struct {
	Name   string `toml:"name"`
	When   string `toml:"when"`
	Action string `toml:"action"`
}

type Classifier struct {
	Threshold  *float64 `toml:"threshold,omitempty"`
	Parts      []string `toml:"parts,omitempty"`
	MinBytes   *uint64  `toml:"min_bytes,omitempty"`
	Window     *uint64  `toml:"window,omitempty"`
	MaxWindows *uint64  `toml:"max_windows,omitempty"`
}

// local names the keys that belong to one data plane, not to a policy.
var local = map[string]string{
	"listen":             "where a data plane listens",
	"audit":              "a data plane's audit file",
	"routes":             "a data plane's routes",
	"control":            "how a data plane reaches the control plane",
	"mcp.pins":           "a data plane's pins file",
	"classifier.model":   "a data plane's model directory",
	"classifier.threads": "a data plane's thread count",
	"classifier.cache":   "a data plane's cache size",
	"agentshield":        "whether a data plane asks the control plane about tool calls",
}

// Parse reads and checks a policy. Every mistake is reported at once.
func Parse(text []byte) (*Policy, error) {
	var raw map[string]any
	if err := toml.Unmarshal(text, &raw); err != nil {
		return nil, fmt.Errorf("not TOML: %w", err)
	}
	var errs []error
	for key, why := range local {
		if has(raw, key) {
			errs = append(errs, fmt.Errorf("%s is %s, and cannot be set by a policy", key, why))
		}
	}
	var p Policy
	dec := toml.NewDecoder(bytes.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		var strict *toml.StrictMissingError
		if errors.As(err, &strict) {
			for _, e := range strict.Errors {
				key := strings.Join(e.Key(), ".")
				if _, ok := local[key]; !ok {
					errs = append(errs, fmt.Errorf("%s is not a policy key", key))
				}
			}
		} else {
			errs = append(errs, err)
		}
	}
	errs = append(errs, p.check()...)
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return &p, nil
}

// isLocal reports whether a key is a data plane's own, or inside one.
func isLocal(key string) bool {
	for k := range local {
		if key == k || strings.HasPrefix(key, k+".") {
			return true
		}
	}
	return false
}

func has(m map[string]any, dotted string) bool {
	head, rest, nested := strings.Cut(dotted, ".")
	v, ok := m[head]
	if !ok || !nested {
		return ok
	}
	sub, ok := v.(map[string]any)
	return ok && has(sub, rest)
}

func oneOf(field, v string, allowed ...string) error {
	if v == "" {
		return nil
	}
	for _, a := range allowed {
		if v == a {
			return nil
		}
	}
	return fmt.Errorf("%s = %q: want one of %s", field, v, strings.Join(allowed, ", "))
}

func (p *Policy) check() []error {
	var errs []error
	add := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	add(oneOf("mode", p.Mode, "enforce", "monitor"))
	add(oneOf("fail", p.Fail, "closed", "open"))
	for _, m := range p.AllowModels {
		if strings.TrimSpace(m) == "" {
			add(errors.New("allow_models has an empty entry"))
		}
	}
	if d := p.Detect; d != nil {
		acts := []string{"redact", "log", "off"}
		add(oneOf("detect.secrets", d.Secrets, acts...))
		add(oneOf("detect.pii", d.PII, acts...))
		add(oneOf("detect.entropy", d.Entropy, acts...))
		add(oneOf("detect.injection", d.Injection, acts...))
		add(oneOf("detect.classifier", d.Classifier, acts...))
	}
	if l := p.Limits; l != nil {
		for name, v := range map[string]*uint64{"limits.tokens_per_minute": l.TokensPerMinute, "limits.tokens_per_day": l.TokensPerDay} {
			if v != nil && *v == 0 {
				add(fmt.Errorf("%s = 0 would refuse every call; leave it out for no limit", name))
			}
		}
		if l.RequestsPerMinute != nil && *l.RequestsPerMinute == 0 {
			add(errors.New("limits.requests_per_minute = 0 would refuse every call; leave it out for no limit"))
		}
	}
	if m := p.MCP; m != nil {
		add(oneOf("mcp.on_change", m.OnChange, "block", "log"))
		add(oneOf("mcp.on_new", m.OnNew, "allow", "block"))
		add(oneOf("mcp.default", m.Default, "allow", "deny"))
		seen := map[string]bool{}
		for i, r := range m.Rules {
			where := fmt.Sprintf("mcp.rules[%d]", i)
			if strings.TrimSpace(r.Name) == "" {
				add(fmt.Errorf("%s needs a name", where))
			} else {
				where = fmt.Sprintf("mcp rule %q", r.Name)
				if seen[r.Name] {
					add(fmt.Errorf("%s is named twice", where))
				}
				seen[r.Name] = true
			}
			if r.Action == "" {
				add(fmt.Errorf("%s needs an action", where))
			}
			add(oneOf(where+" action", r.Action, "deny", "allow", "log"))
			prg, err := Compile(r.When)
			if err != nil {
				add(fmt.Errorf("%s: %w", where, err))
			}
			m.compiled = append(m.compiled, prg)
		}
	}
	if c := p.Classifier; c != nil {
		if c.Threshold != nil && (*c.Threshold <= 0 || *c.Threshold > 1) {
			add(fmt.Errorf("classifier.threshold = %v: want more than 0, at most 1", *c.Threshold))
		}
		for _, part := range c.Parts {
			add(oneOf("classifier.parts", part, "system", "user", "assistant", "tool_call", "tool_result", "tool_spec", "other"))
		}
		if c.Window != nil && (*c.Window < 16 || *c.Window > 512) {
			add(fmt.Errorf("classifier.window = %d: want 16 to 512", *c.Window))
		}
	}
	return errs
}

// Decision is what a policy's rules make of one tool call, as the data plane
// decides it: rules in order, the first deny or allow decides, log rules are
// noted, and a rule that fails counts as matched if it denies.
type Decision struct {
	DeniedBy string
	Noted    []string
	// Failed names rules that could not be evaluated.
	Failed []string
}

// Decide runs the policy's MCP rules on one call. ok is false when the
// policy sets no rules, and so says nothing about calls.
func (p *Policy) Decide(server, tool string, args []byte) (d Decision, ok bool) {
	if p.MCP == nil || (len(p.MCP.Rules) == 0 && p.MCP.Default == "") {
		return d, false
	}
	for i, r := range p.MCP.Rules {
		matched, err := p.MCP.compiled[i].Eval(server, tool, args)
		if err != nil {
			d.Failed = append(d.Failed, r.Name)
			matched = r.Action == "deny"
		}
		if !matched {
			continue
		}
		switch r.Action {
		case "deny":
			d.DeniedBy = r.Name
			return d, true
		case "allow":
			return d, true
		default:
			d.Noted = append(d.Noted, r.Name)
		}
	}
	if p.MCP.Default == "deny" {
		d.DeniedBy = "default"
	}
	return d, true
}

// ModelAllowed reports whether the allowlist lets a model through, as the
// data plane reads it: exact, or a prefix ending in *. ok is false when the
// policy sets no allowlist.
func (p *Policy) ModelAllowed(model string) (allowed, ok bool) {
	if len(p.AllowModels) == 0 {
		return true, false
	}
	for _, m := range p.AllowModels {
		if prefix, star := strings.CutSuffix(m, "*"); star && strings.HasPrefix(model, prefix) || m == model {
			return true, true
		}
	}
	return false, true
}

// Act is what the policy does with a category of finding, or "" when it does
// not say.
func (p *Policy) Act(category string) string {
	if p.Detect == nil {
		return ""
	}
	switch category {
	case "secret":
		return p.Detect.Secrets
	case "pii":
		return p.Detect.PII
	case "entropy":
		return p.Detect.Entropy
	case "injection":
		return p.Detect.Injection
	case "classifier":
		return p.Detect.Classifier
	}
	return ""
}

// Normal is the policy as the control plane stores and sends it: re-encoded,
// so two texts that say the same thing have the same hash.
func (p *Policy) Normal() ([]byte, error) {
	return toml.Marshal(p)
}

// Hash names a policy's content.
func Hash(normal []byte) string {
	sum := sha256.Sum256(normal)
	return hex.EncodeToString(sum[:8])
}
