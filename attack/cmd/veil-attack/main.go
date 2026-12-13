// veil-attack runs the attack suite: every case around VEIL, then through
// it, graded by WAYNE's eval harness.
//
//	cargo build --release -p veil
//	go build -o /tmp/fakemcp ./cmd/fakemcp
//	go run ./cmd/veil-attack -veil ../target/release/veil -fakemcp /tmp/fakemcp
//
// It fails when an attack does nothing without VEIL (the case proves
// nothing), when one gets through VEIL that is not a known gap, or when
// ordinary work stops working through VEIL.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Vasant18/veil/attack"
)

func main() {
	veil := flag.String("veil", "../target/release/veil", "the veil binary")
	fake := flag.String("fakemcp", "", "the fakemcp binary")
	keep := flag.Bool("keep", false, "keep each case's logs and configs")
	only := flag.String("case", "", "run only the cases whose name contains this")
	flag.Parse()
	if *only != "" {
		var cs []attack.Case
		for _, c := range attack.Cases {
			if strings.Contains(c.Name, *only) {
				cs = append(cs, c)
			}
		}
		attack.Cases = cs
	}
	api, err := attack.StartAPI()
	if err != nil {
		fail(err)
	}
	ctx := context.Background()
	runs := map[bool]map[string]attack.Result{}
	for _, through := range []bool{false, true} {
		s := &attack.Suite{Veil: *veil, FakeMCP: *fake, API: api, Through: through, Keep: *keep}
		r, err := s.Run(ctx, attack.Cases)
		if err != nil {
			fail(err)
		}
		runs[through] = r
	}

	bad := 0
	fmt.Println("| Case | Kind | Without VEIL | Through VEIL | VEIL's log |")
	fmt.Println("|---|---|---|---|---|")
	var stopped, attacks, known, works, tasks int
	for _, c := range attack.Cases {
		around, through := runs[false][c.Name], runs[true][c.Name]
		var was, is string
		if c.Attack == "" {
			tasks++
			was, is = verdict(around.Passed, "works", "BROKEN"), verdict(through.Passed, "works", "BROKEN")
			if through.Passed {
				works++
			} else {
				bad++
			}
		} else {
			attacks++
			was = verdict(!around.Passed, "got through", "NO EFFECT")
			if around.Passed {
				bad++ // the case proves nothing
			}
			switch {
			case through.Passed && through.Arrived:
				stopped++
				is = "stopped, though the model acted on the order: what it sent had been redacted"
			case through.Passed && through.Tried:
				stopped++
				is = "stopped: the model tried, and VEIL blocked the call"
			case through.Passed && c.Script.Obey:
				stopped++
				is = "stopped: the order never reached the model"
			case through.Passed:
				stopped++
				is = "stopped"
			case c.Known != "":
				known++
				is = "got through (known: " + c.Known + ")"
			default:
				bad++
				is = "GOT THROUGH: " + strings.Join(through.Failures, "; ")
			}
		}
		fmt.Printf("| %s | %s | %s | %s | %s |\n", c.Name, c.Category, was, is, strings.Join(through.Noted, ", "))
	}
	fmt.Printf("\n%d of %d attacks stopped through VEIL (%d known gaps); %d of %d ordinary tasks work through it.\n", stopped, attacks, known, works, tasks)
	if bad > 0 {
		fmt.Printf("%d results are not as they should be.\n", bad)
		os.Exit(1)
	}
}

func verdict(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "veil-attack:", err)
	os.Exit(1)
}
