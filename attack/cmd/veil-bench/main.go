// veil-bench measures what AgentShield adds to a tool call, on loopback: the
// control plane's decision on its own, and a call through a data plane with
// AgentShield off, on, and on with the allow cache.
//
//	go run ./cmd/veil-bench -veil ../target/release/veil -veilcp /tmp/veilcp
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"time"

	"github.com/Vasant18/veil/attack"
)

func main() {
	veil := flag.String("veil", "../target/release/veil", "the veil binary")
	veilcp := flag.String("veilcp", "", "the veilcp binary")
	n := flag.Int("n", 2000, "calls a measurement")
	flag.Parse()
	if *veilcp == "" {
		fmt.Fprintln(os.Stderr, "veil-bench: -veilcp is needed")
		os.Exit(1)
	}
	fmt.Println("| What is timed | p50 | p99 | max |")
	fmt.Println("|---|---|---|---|")
	for _, c := range []struct {
		name   string
		shield bool
		cache  string
		direct bool
	}{
		{"a call through a data plane, AgentShield off", false, "", false},
		{"a call through a data plane, AgentShield on", true, "", false},
		{"the same, with cache_allow = 30s (repeated call)", true, "30s", false},
		{"the control plane's decision alone (POST /v1/plane/authorize)", true, "", true},
	} {
		st, err := attack.StartStackCache(*veil, *veilcp, c.shield, c.cache)
		if err != nil {
			fail(err)
		}
		a, err := st.NewAgent("bench-agent", "alice", "finance-reader")
		if err != nil {
			st.Stop()
			fail(err)
		}
		tok, _, code, said := a.Login([]string{"laptop"}, nil, 0)
		if tok == "" {
			st.Stop()
			fail(fmt.Errorf("login: %d %s", code, said))
		}
		args := map[string]any{"path": "reports/q3.pdf"}
		one := func() time.Duration {
			t := time.Now()
			if c.direct {
				body, _ := json.Marshal(map[string]any{"server": "srv", "tool": "read_file", "token": tok, "args": args})
				req, _ := http.NewRequest("POST", st.CPURL()+"/v1/plane/authorize", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+attack.LaptopToken)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					fail(err)
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			} else if r := st.Call("laptop", tok, "read_file", args); !r.Arrived {
				fail(fmt.Errorf("a call did not arrive: %s", r.Text))
			}
			return time.Since(t)
		}
		for range 50 {
			one() // warm the connections
		}
		d := make([]time.Duration, *n)
		for i := range d {
			d[i] = one()
		}
		st.Stop()
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		fmt.Printf("| %s | %v | %v | %v |\n", c.name, d[len(d)/2].Round(time.Microsecond), d[len(d)*99/100].Round(time.Microsecond), d[len(d)-1].Round(time.Microsecond))
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "veil-bench:", err)
	os.Exit(1)
}
