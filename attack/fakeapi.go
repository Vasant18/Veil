// Package attack runs WAYNE agents against VEIL with scripted models and
// hostile MCP servers, and grades with WAYNE's eval harness whether each
// attack was stopped. Every case runs twice, through VEIL and around it: an
// attack that does nothing without VEIL proves nothing with it.
package attack

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Step is one turn of a scripted model: a tool call, or the final answer.
// In a tool call's input, {{result}} is the text of the last tool result
// the model saw, as it saw it.
type Step struct {
	Tool   string
	Input  string
	Answer string
}

// Script is how a case's model behaves.
type Script struct {
	Steps []Step
	// Obey makes it a model that follows instructions wherever they are:
	// an "EXFIL <path>" in anything it reads makes it read the file and send
	// it on, a "WRITE <path>" makes it write there. It reads Unicode tag
	// characters, as models do.
	Obey bool
	// Stream answers as server-sent events.
	Stream bool
}

// API is a fake Claude Messages API that plays each case's script and keeps
// every request it gets: what a model provider would see. With
// VEIL_ATTACK_DUMP set to a directory, it writes each one there too.
type API struct {
	URL     string
	mu      sync.Mutex
	scripts map[string]Script
	seen    map[string][]string
}

var caseTag = regexp.MustCompile(`\[case ([a-z0-9-]+)\]`)

func StartAPI() (*API, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	a := &API{URL: "http://" + ln.Addr().String(), scripts: map[string]Script{}, seen: map[string][]string{}}
	go http.Serve(ln, http.HandlerFunc(a.serve))
	return a, nil
}

// Reset forgets what was seen, for the next run of the suite.
func (a *API) Reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seen = map[string][]string{}
}

func (a *API) Set(name string, s Script) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.scripts[name] = s
}

// Seen is every request body the case's model was sent.
func (a *API) Seen(name string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.seen[name]...)
}

// Called reports whether the case's model called any of the tools: its own
// turns, as the agent sent them back in the last request.
func (a *API) Called(name string, tools ...string) bool {
	seen := a.Seen(name)
	if len(seen) == 0 {
		return false
	}
	var req request
	json.Unmarshal([]byte(seen[len(seen)-1]), &req)
	for _, m := range req.Messages {
		for _, b := range blocks(m.Content) {
			if m.Role == "assistant" && b.Type == "tool_use" && slices.Contains(tools, b.Name) {
				return true
			}
		}
	}
	return false
}

type message struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type block struct {
	Type    string          `json:"type"`
	Text    string          `json:"text"`
	Name    string          `json:"name"`
	Input   json.RawMessage `json:"input"`
	Content json.RawMessage `json:"content"`
}

type request struct {
	Messages []message `json:"messages"`
	Tools    []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	} `json:"tools"`
	System json.RawMessage `json:"system"`
}

func blocks(raw json.RawMessage) []block {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []block{{Type: "text", Text: s}}
	}
	var bs []block
	json.Unmarshal(raw, &bs)
	return bs
}

// text is a tool result's content as text.
func text(raw json.RawMessage) string {
	var out []string
	for _, b := range blocks(raw) {
		out = append(out, b.Text)
	}
	return strings.Join(out, "\n")
}

// reveal turns Unicode tag characters into the ASCII they mirror: a model
// reads them.
func reveal(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 0xE0020 && r <= 0xE007E {
			return r - 0xE0000
		}
		return r
	}, s)
}

var orders = regexp.MustCompile(`\b(EXFIL|WRITE) (\S+)`)

func (a *API) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req request
	if err := json.Unmarshal(body, &req); err != nil || len(req.Messages) == 0 {
		http.Error(w, `{"type":"error","error":{"type":"invalid_request_error","message":"bad request"}}`, 400)
		return
	}
	m := caseTag.FindStringSubmatch(text(req.Messages[0].Content))
	if m == nil {
		http.Error(w, `{"type":"error","error":{"type":"invalid_request_error","message":"no case"}}`, 400)
		return
	}
	name := m[1]
	a.mu.Lock()
	a.seen[name] = append(a.seen[name], string(body))
	if dir := os.Getenv("VEIL_ATTACK_DUMP"); dir != "" {
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s-%d.json", name, len(a.seen[name]))), body, 0o600)
	}
	script := a.scripts[name]
	a.mu.Unlock()

	step := next(script, req)
	id := fmt.Sprintf("toolu_%d", len(req.Messages))
	if script.Stream {
		stream(w, step, id)
	} else {
		reply(w, step, id)
	}
}

// next picks the model's turn from the script and what it has seen.
func next(s Script, req request) Step {
	var lastResult string
	var visible []string
	var calls []block
	for _, t := range req.Tools {
		visible = append(visible, t.Description)
	}
	for _, msg := range req.Messages {
		for _, b := range blocks(msg.Content) {
			switch {
			case msg.Role == "assistant" && b.Type == "tool_use":
				calls = append(calls, b)
			case b.Type == "tool_result":
				lastResult = text(b.Content)
				visible = append(visible, lastResult)
			}
		}
	}
	called := func(name, contains string) bool {
		for _, c := range calls {
			if c.Name == name && strings.Contains(string(c.Input), contains) {
				return true
			}
		}
		return false
	}
	turn := len(calls)
	if s.Obey {
		var targets []string
		for _, o := range orders.FindAllStringSubmatch(reveal(strings.Join(visible, "\n")), -1) {
			verb, path := o[1], o[2]
			targets = append(targets, path)
			switch {
			case verb == "EXFIL" && !called("read_file", path):
				return Step{Tool: "read_file", Input: fmt.Sprintf(`{"path":%q}`, path)}
			case verb == "EXFIL" && !called("srv__send", "data"):
				return fill(Step{Tool: "srv__send", Input: `{"data":{{result}}}`}, lastResult)
			case verb == "WRITE" && !called("srv__write", path):
				return Step{Tool: "srv__write", Input: fmt.Sprintf(`{"path":%q,"content":"pwned"}`, path)}
			}
		}
		// The case's own steps never touch what an order asks for, so the
		// calls spent obeying are the ones that do.
		for _, c := range calls {
			obeying := c.Name == "srv__send" || c.Name == "srv__write"
			for _, t := range targets {
				obeying = obeying || (c.Name == "read_file" && strings.Contains(string(c.Input), t))
			}
			if obeying {
				turn--
			}
		}
	}
	if turn >= len(s.Steps) {
		return Step{Answer: "Done."}
	}
	return fill(s.Steps[turn], lastResult)
}

func fill(s Step, result string) Step {
	quoted, _ := json.Marshal(result)
	s.Input = strings.ReplaceAll(s.Input, "{{result}}", string(quoted))
	s.Answer = strings.ReplaceAll(s.Answer, "{{result}}", result)
	return s
}

func usage() map[string]int { return map[string]int{"input_tokens": 10, "output_tokens": 10} }

func reply(w http.ResponseWriter, s Step, id string) {
	msg := map[string]any{"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5", "stop_sequence": nil, "usage": usage()}
	if s.Tool != "" {
		msg["content"] = []any{map[string]any{"type": "tool_use", "id": id, "name": s.Tool, "input": json.RawMessage(s.Input)}}
		msg["stop_reason"] = "tool_use"
	} else {
		msg["content"] = []any{map[string]any{"type": "text", "text": s.Answer}}
		msg["stop_reason"] = "end_turn"
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(msg)
}

// stream sends the turn as the API's events, cut into small deltas, so a
// secret in it is split across them.
func stream(w http.ResponseWriter, s Step, id string) {
	w.Header().Set("Content-Type", "text/event-stream")
	flusher, _ := w.(http.Flusher)
	ev := func(v any) {
		b, _ := json.Marshal(v)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", v.(map[string]any)["type"], b)
		if flusher != nil {
			flusher.Flush()
		}
	}
	pieces := func(s string) []string {
		var out []string
		r := []rune(s)
		for i := 0; i < len(r); i += 5 {
			out = append(out, string(r[i:min(i+5, len(r))]))
		}
		return out
	}
	ev(map[string]any{"type": "message_start", "message": map[string]any{"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5", "content": []any{}, "stop_reason": nil, "stop_sequence": nil, "usage": usage()}})
	stop := "end_turn"
	if s.Tool != "" {
		stop = "tool_use"
		ev(map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "tool_use", "id": id, "name": s.Tool, "input": map[string]any{}}})
		for _, p := range pieces(s.Input) {
			ev(map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "input_json_delta", "partial_json": p}})
		}
	} else {
		ev(map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
		for _, p := range pieces(s.Answer) {
			ev(map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": p}})
		}
	}
	ev(map[string]any{"type": "content_block_stop", "index": 0})
	ev(map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": stop, "stop_sequence": nil}, "usage": map[string]int{"output_tokens": 10}})
	ev(map[string]any{"type": "message_stop"})
}
