package assistant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Vasant18/veil/controlplane/authz"
)

// Client is the control plane's admin API, with only what the assistant may
// do: replay a draft and store it inactive.
type Client struct {
	Base  string
	Token string
	// Since is how far back a draft is replayed.
	Since time.Duration
	HTTP  *http.Client
}

func (c *Client) do(ctx context.Context, path string, body []byte) ([]byte, error) {
	h := c.HTTP
	if h == nil {
		h = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(c.Base, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := h.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(out, &e) == nil && e.Error != "" {
			return nil, errors.New(e.Error)
		}
		return nil, fmt.Errorf("the control plane said %s", resp.Status)
	}
	return out, nil
}

// Dryrun replays the draft against the last day of decisions.
func (c *Client) Dryrun(ctx context.Context, policy []byte) (authz.Report, error) {
	since := c.Since
	if since == 0 {
		since = 24 * time.Hour
	}
	var r authz.Report
	out, err := c.do(ctx, "/v1/authz/dryrun?since_ms="+fmt.Sprint(time.Now().Add(-since).UnixMilli()), policy)
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(out, &r)
}

// Store keeps the draft as a version that is not active.
func (c *Client) Store(ctx context.Context, policy []byte, note string) (Stored, error) {
	var s Stored
	out, err := c.do(ctx, "/v1/authz/policies?note="+url.QueryEscape(note), policy)
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(out, &s)
}
