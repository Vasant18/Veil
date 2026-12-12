package policy

import (
	"testing"
)

func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"mode = \"enforce\"\n",
		"allow_models = [\"claude-*\"]\n[detect]\nsecrets = \"redact\"\n",
		"[[mcp.rules]]\nname = \"r\"\nwhen = 'tool == \"x\"'\naction = \"deny\"\n",
		"[limits]\nrequests_per_minute = 5\n[classifier]\nthreshold = 0.5\nparts = [\"tool_result\"]\n",
		"listen = \"x\"\n[mcp]\npins = \"p\"\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		p, err := Parse([]byte(text))
		if err != nil {
			return
		}
		// What is stored and sent must read back as the same policy.
		normal, err := p.Normal()
		if err != nil {
			t.Fatalf("a parsed policy does not encode: %v", err)
		}
		again, err := Parse(normal)
		if err != nil {
			t.Fatalf("the normal form does not parse: %v\n%s", err, normal)
		}
		renormal, _ := again.Normal()
		if Hash(normal) != Hash(renormal) {
			t.Fatalf("normalising twice changed it:\n%s\n---\n%s", normal, renormal)
		}
	})
}

func FuzzRule(f *testing.F) {
	f.Add(`tool == "x"`, `{"path":"a"}`)
	f.Add(`args.cmd.exists(c, c == "rm")`, `{"cmd":["rm"]}`)
	f.Add(`size(args.x) > 2 && args.n % 2 == 0`, `{"x":"abc","n":4}`)
	f.Add(`args.p.matches("^a+$")`, `{"p":"aaa"}`)
	f.Fuzz(func(t *testing.T, rule, args string) {
		prg, err := Compile(rule)
		if err != nil {
			return
		}
		prg.Eval("fs", "t", []byte(args))
	})
}
