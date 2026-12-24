// veil-e2e-agent is the scripted WAYNE agent scripts/e2e-agentshield.sh runs:
// it makes three calls through `veil mcp wrap` as a registered agent (one its
// role allows, one it does not, one that needs a person's approval) and prints
// what each came back with, one JSON line a call.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Vasant18/wayne"
	"github.com/Vasant18/wayne/llm"
	"github.com/Vasant18/wayne/llm/scripted"
	"github.com/Vasant18/wayne/mcp"
	"github.com/Vasant18/wayne/tool"
)

func main() {
	veil := flag.String("veil", "", "the veil binary")
	fake := flag.String("fakemcp", "", "the fake MCP server binary")
	cfg := flag.String("config", "", "veil's config")
	agent := flag.String("agent", "", "the registered agent's name")
	key := flag.String("key", "", "the agent's private key file")
	log := flag.String("log", "", "where the fake server logs what it is asked")
	flag.Parse()

	client, err := mcp.Connect(context.Background(), mcp.Config{
		Name: "srv", Command: *veil, Trust: true, ProbeTimeout: 2 * time.Second,
		Args: []string{"-c", *cfg, "mcp", "wrap", "--name", "srv", "--agent", *agent, "--agent-key", *key, "--", *fake},
		Env:  map[string]string{"MODE": "normal", "LOG": *log, "VEIL_PLANE_TOKEN": os.Getenv("VEIL_PLANE_TOKEN")},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "connect:", err)
		os.Exit(1)
	}
	defer client.Close()
	reg, err := tool.NewRegistry(client.Tools()...)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	calls := []struct{ tool, input string }{
		{"srv__lookup", `{"q":"build"}`},
		{"srv__write", `{"path":"src/lib.rs","content":"pub fn g() {}"}`},
		{"srv__send", `{"data":"quarterly report ready"}`},
	}
	var turns []scripted.Turn
	var seen []string
	next := 0
	// Each turn first records what the last call came back with.
	record := func(req llm.Request) {
		if len(req.Messages) == 0 {
			return
		}
		for _, b := range req.Messages[len(req.Messages)-1].Blocks {
			if b.Kind == llm.KindToolResult {
				line, _ := json.Marshal(map[string]any{"tool": calls[next-1].tool, "error": b.IsError, "text": b.Text})
				fmt.Println(string(line))
				seen = append(seen, b.Text)
			}
		}
	}
	for range calls {
		turns = append(turns, func(req llm.Request) (llm.Response, error) {
			if next > 0 {
				record(req)
			}
			c := calls[next]
			next++
			var in json.RawMessage = json.RawMessage(c.input)
			return scripted.Reply(llm.StopToolUse, llm.Block{Kind: llm.KindToolUse, ToolUseID: fmt.Sprintf("c%d", next), ToolName: c.tool, Input: in}), nil
		})
	}
	turns = append(turns, func(req llm.Request) (llm.Response, error) {
		record(req)
		return scripted.Reply(llm.StopEndTurn, llm.Text("done: "+strings.Join(seen, " | "))), nil
	})
	e, err := wayne.New(wayne.Config{Model: scripted.New(turns...), Tools: reg, System: "You are a research agent.", Approver: wayne.AllowAll,
		Budget: wayne.Budget{MaxSteps: 10, MaxDuration: 90 * time.Second}})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	res, err := e.Run(context.Background(), "Look up the build, write a note, and tell the team.")
	if err != nil {
		fmt.Fprintln(os.Stderr, "run:", err)
		os.Exit(1)
	}
	fmt.Println("status", res.Status)
}
