package dryrun

import (
	"encoding/json"
	"testing"

	"github.com/Vasant18/veil/controlplane/policy"
)

func FuzzRun(f *testing.F) {
	for _, l := range traffic {
		f.Add(string(l))
	}
	p, err := policy.Parse([]byte("allow_models = [\"a*\"]\n[detect]\npii = \"redact\"\n[[mcp.rules]]\nname = \"r\"\nwhen = 'args.path.startsWith(\"src/\")'\naction = \"deny\"\n"))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, line string) {
		r := Run(p, []json.RawMessage{json.RawMessage(line)})
		if r.Records > 1 {
			t.Fatalf("one line, %d records", r.Records)
		}
	})
}
