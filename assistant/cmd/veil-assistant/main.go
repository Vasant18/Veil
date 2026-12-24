// veil-assistant drafts an authorization policy from plain English and
// stores it as an inactive version. A person activates it with
// `veilctl authz activate`.
//
//	VEILCTL_URL=http://127.0.0.1:8790 VEILCTL_TOKEN=... \
//	VEIL_ASSISTANT_ANTHROPIC_KEY=... \
//	veil-assistant draft "Allow the finance agent to read invoices but never modify them"
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/Vasant18/veil/assistant"
	"github.com/Vasant18/wayne/llm"
	"github.com/Vasant18/wayne/llm/anthropic"
	"github.com/anthropics/anthropic-sdk-go/option"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, nil); err != nil {
		fmt.Fprintln(os.Stderr, "veil-assistant:", err)
		os.Exit(1)
	}
}

// run takes a model for tests; nil builds the real one from the environment.
func run(args []string, out io.Writer, model llm.Model) error {
	if len(args) == 0 || args[0] != "draft" {
		return errors.New(`usage: veil-assistant draft [-since 24h] "what the policy should do"`)
	}
	fs := flag.NewFlagSet("draft", flag.ContinueOnError)
	since := fs.Duration("since", 24*time.Hour, "replay the draft against decisions this far back")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	request := strings.Join(fs.Args(), " ")
	if request == "" {
		return errors.New("say what the policy should do")
	}
	token := os.Getenv("VEILCTL_TOKEN")
	if token == "" {
		return errors.New("set VEILCTL_TOKEN to the control plane's admin token")
	}
	base := os.Getenv("VEILCTL_URL")
	if base == "" {
		base = "http://127.0.0.1:8790"
	}
	if model == nil {
		key := os.Getenv("VEIL_ASSISTANT_ANTHROPIC_KEY")
		if key == "" {
			return errors.New("set VEIL_ASSISTANT_ANTHROPIC_KEY to a model key for the assistant")
		}
		name := os.Getenv("VEIL_ASSISTANT_MODEL")
		if name == "" {
			name = "claude-sonnet-5"
		}
		model = anthropic.New(anthropic.Config{Model: name, Options: []option.RequestOption{option.WithAPIKey(key)}})
	}
	a := &assistant.Assistant{
		Model:  model,
		Plane:  &assistant.Client{Base: base, Token: token, Since: *since},
		Logger: func(f string, args ...any) { fmt.Fprintf(os.Stderr, f+"\n", args...) },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	d, err := a.Draft(ctx, request)
	if err != nil {
		return err
	}
	print(out, d)
	return nil
}

func print(out io.Writer, d *assistant.Draft) {
	fmt.Fprintf(out, "Draft policy (version %d, %s), stored and not active:\n\n%s\n", d.Stored.Version, d.Stored.Hash, clean(d.Policy))
	fmt.Fprintf(out, "What it does:\n%s\n", clean(d.Explanation))
	if len(d.Assumptions) > 0 {
		fmt.Fprintln(out, "What the model assumed:")
		for _, a := range d.Assumptions {
			fmt.Fprintf(out, "  - %s\n", clean(a))
		}
		fmt.Fprintln(out)
	}
	if len(d.Warnings) > 0 {
		fmt.Fprintln(out, "Look twice at:")
		for _, w := range d.Warnings {
			fmt.Fprintf(out, "  - %s\n", clean(w))
		}
		fmt.Fprintln(out)
	}
	r := d.Report
	fmt.Fprintf(out, "Against %d decisions already logged: %d would change.\n", r.Checked, r.Checked-r.Unchanged)
	for k, n := range r.Transitions {
		fmt.Fprintf(out, "  %d  %s\n", n, clean(k))
	}
	for _, u := range r.Unchecked {
		fmt.Fprintf(out, "  not replayed: %s\n", clean(u))
	}
	fmt.Fprintf(out, "\nRead it, then: veilctl authz activate %d\n", d.Stored.Version)
}

// clean keeps what a model or a control plane sent from writing to the terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return '?'
		}
		return r
	}, s)
}
