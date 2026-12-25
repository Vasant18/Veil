// A stand-in for a model API, for the demo: it answers POST /v1/messages in
// the Anthropic format with the text it was sent, so you can see what reached
// the "model" after VEIL had looked at it.
package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
)

type content struct {
	Type string          `json:"type"`
	Text string          `json:"text,omitempty"`
	Raw  json.RawMessage `json:"-"`
}

type message struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type request struct {
	Model    string    `json:"model"`
	Messages []message `json:"messages"`
}

func texts(m message) []string {
	var s string
	if json.Unmarshal(m.Content, &s) == nil {
		return []string{s}
	}
	var blocks []content
	var out []string
	if json.Unmarshal(m.Content, &blocks) == nil {
		for _, b := range blocks {
			if b.Text != "" {
				out = append(out, b.Text)
			}
		}
	}
	return out
}

func main() {
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = "127.0.0.1:9000"
	}
	http.HandleFunc("POST /v1/messages", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req request
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "not a messages request", http.StatusBadRequest)
			return
		}
		var seen []string
		for _, m := range req.Messages {
			seen = append(seen, texts(m)...)
		}
		reply := "The model received: " + strings.Join(seen, " | ")
		log.Printf("received %d message(s): %s", len(req.Messages), strings.Join(seen, " | "))
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"id": "msg_demo", "type": "message", "role": "assistant", "model": req.Model,
			"content":     []map[string]string{{"type": "text", "text": reply}},
			"stop_reason": "end_turn",
			"usage":       map[string]int{"input_tokens": len(body) / 4, "output_tokens": len(reply) / 4},
		})
	})
	log.Printf("demo upstream on %s", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}
