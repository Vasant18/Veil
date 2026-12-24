package policy

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The corpus the data plane's tests run too: both must give the same answer
// for every rule, or a policy checked here acts differently there.
func TestSharedCorpus(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/cel-corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus []struct {
		Rule   string          `json:"rule"`
		Server string          `json:"server"`
		Tool   string          `json:"tool"`
		Args   json.RawMessage `json:"args"`
		Want   any             `json:"want"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	for _, c := range corpus {
		server, tool := c.Server, c.Tool
		if server == "" {
			server = "fs"
		}
		if tool == "" {
			tool = "t"
		}
		prg, err := Compile(c.Rule)
		if err != nil {
			t.Errorf("%s: does not compile: %v", c.Rule, err)
			continue
		}
		got, err := prg.Eval(server, tool, c.Args)
		switch want := c.Want.(type) {
		case bool:
			if err != nil || got != want {
				t.Errorf("%s: want %v, got %v (%v)", c.Rule, want, got, err)
			}
		case string:
			if err == nil {
				t.Errorf("%s: want an error, got %v", c.Rule, got)
			}
		}
	}
}

func TestRulesTheDataPlaneCannotRunAreRefused(t *testing.T) {
	for rule, want := range map[string]string{
		`tool.lowerAscii() == "x"`:          "lowerAscii()",
		`args.path.split("/").size() > 3`:   "split",
		`args.cmd.map(c, c != "", c) == []`: "map() with 4 arguments",
		`args.force`:                        "not true or false",
		`tool ==`:                           "Syntax error",
		`undefined_variable == 1`:           "undeclared reference",
		``:                                  "empty",
	} {
		_, err := Compile(rule)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want an error with %q, got %v", rule, want, err)
		}
	}
}

func TestLocalKeysAndMistakesAreRefusedTogether(t *testing.T) {
	_, err := Parse([]byte(`
listen = "0.0.0.0:8787"
mode = "strict"

[detect]
secrets = "block"

[mcp]
pins = "/tmp/pins.json"
on_new = "allow"

[[mcp.rules]]
name = "no deletes"
when = 'tool.startsWith("delete")'
action = "deny"

[[mcp.rules]]
name = "no deletes"
when = 'tool.lowerAscii() == "rm"'
action = "drop"

[classifier]
model = "models/x"
threshold = 1.5

[agentshield]
enabled = true
approval_wait = "30s"

[[routes]]
prefix = "/"
upstream = "https://api.anthropic.com"
`))
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{
		"listen is where a data plane listens",
		"routes is a data plane's routes",
		"mcp.pins is a data plane's pins file",
		"classifier.model is a data plane's model directory",
		"agentshield is whether a data plane asks the control plane about tool calls",
		`mode = "strict"`,
		`detect.secrets = "block"`,
		`"no deletes" is named twice`,
		`action = "drop"`,
		"lowerAscii()",
		"classifier.threshold = 1.5",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "is not a policy key") {
		t.Errorf("local keys are reported as local, not unknown:\n%v", err)
	}
	if strings.Contains(err.Error(), "agentshield.") {
		t.Errorf("a local table's own keys are not reported one by one:\n%v", err)
	}
}

func TestAGoodPolicyNormalisesTheSameWhateverItsLayout(t *testing.T) {
	a, err := Parse([]byte(`
mode = "enforce"
allow_models = ["claude-opus-5"]
[detect]
secrets = "redact"
pii = "log"
[[mcp.rules]]
name = "writes stay in src"
when = 'tool == "write_file" && !args.path.startsWith("src/")'
action = "deny"
`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]byte("allow_models=['claude-opus-5']\nmode='enforce'\n[mcp]\nrules=[{name='writes stay in src', when='tool == \"write_file\" && !args.path.startsWith(\"src/\")', action='deny'}]\n[detect]\npii='log'\nsecrets='redact'\n"))
	if err != nil {
		t.Fatal(err)
	}
	na, _ := a.Normal()
	nb, _ := b.Normal()
	if Hash(na) != Hash(nb) {
		t.Errorf("same policy, different hashes:\n%s\n---\n%s", na, nb)
	}
	if _, err := Parse([]byte(`typo_key = 1`)); err == nil || !strings.Contains(err.Error(), "typo_key is not a policy key") {
		t.Errorf("unknown key: %v", err)
	}
}
