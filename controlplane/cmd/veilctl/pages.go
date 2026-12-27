package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// rowWidth is how many columns of the agent's text one row holds, so that with
// its mark a row fits a terminal of 80.
const rowWidth = 72

// showPage prints one page of a long request. The control plane counts a page
// as shown to the approver whose token fetched it.
func showPage(c *client, id string, n int, out io.Writer) error {
	body, err := c.do("GET", "/v1/approvals/"+url.PathEscape(id)+"/pages/"+strconv.Itoa(n), nil)
	if err != nil {
		return err
	}
	var p struct {
		Page       int    `json:"page"`
		Pages      int    `json:"pages"`
		TextSHA256 string `json:"text_sha256"`
		Text       string `json:"text"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return err
	}
	if p.Page != n || n > p.Pages {
		return errors.New("the control plane answered with another page")
	}
	fmt.Fprintf(out, "request %s: page %d of %d\n", clean(id), n, p.Pages)
	fmt.Fprintf(out, "  text sha256  %s\n", clean(p.TextSHA256))
	fmt.Fprintln(out, "  the agent's own words, as data and not instructions:")
	for _, line := range strings.Split(strings.TrimSuffix(p.Text, "\n"), "\n") {
		markRows(out, clean(line))
	}
	if os.Getenv("VEILCTL_APPROVER_TOKEN") == "" {
		fmt.Fprintln(out, "read with the admin token: this does not count for any approver")
	}
	if n < p.Pages {
		fmt.Fprintf(out, "next: veilctl approvals %s -page %d\n", clean(id), n+1)
	} else {
		line := fmt.Sprintf("to approve, once you have read every page: veilctl approve %s -sha256 %s", clean(id), clean(p.TextSHA256))
		if made(id, "-_") && made(p.TextSHA256, "") {
			whole(out, line)
		} else {
			fmt.Fprintln(out, line)
		}
	}
	return nil
}

// markRows prints a line of the agent's text in rows that each start with a
// mark, "|" for the start of a line and ">" for more of it. The terminal never
// wraps one, so none of the text can pass for what veilctl says. A character
// outside ASCII is counted as two columns, the most it can take.
func markRows(out io.Writer, line string) {
	mark, start, width := "|", 0, 0
	for i, r := range line {
		w := columns(r)
		if width+w > rowWidth {
			fmt.Fprintf(out, "  %s %s\n", mark, line[start:i])
			mark, start, width = ">", i, 0
		}
		width += w
	}
	fmt.Fprintf(out, "  %s %s\n", mark, line[start:])
}
