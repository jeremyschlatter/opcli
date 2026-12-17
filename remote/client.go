package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// RequesterClient is the phone's connection to a requester's daemon.
type RequesterClient struct {
	URL  string // e.g. http://mac-mini.tailnet.ts.net:7577
	HTTP *http.Client
}

func (c *RequesterClient) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 40 * time.Second} // past the daemon's 25s long poll
}

// Fetch returns the requests waiting for the phone. With wait, the daemon
// holds the call open for a while if there are none.
func (c *RequesterClient) Fetch(ctx context.Context, wait bool) ([]SignedRequest, error) {
	url := strings.TrimSuffix(c.URL, "/") + "/v1/requests"
	if !wait {
		url += "?wait=0"
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("fetching requests: %s: %s", resp.Status, bytes.TrimSpace(body))
	}
	var reqs []SignedRequest
	if err := json.NewDecoder(resp.Body).Decode(&reqs); err != nil {
		return nil, err
	}
	return reqs, nil
}

// Send delivers a sealed reply.
func (c *RequesterClient) Send(ctx context.Context, sealed *SealedReply) error {
	body, err := json.Marshal(sealed)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(c.URL, "/")+"/v1/replies", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("sending reply: %s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	return nil
}

// Serve answers the requester's requests until ctx ends. Requests whose refs
// are all always allowed are answered without asking; for the others,
// decide is asked (it shows you the request and returns your answer). A
// request that fails to open, say because it isn't signed by the paired
// requester, is reported to logf and left unanswered.
func (p *Phone) Serve(ctx context.Context, c *RequesterClient, decide func(*Request) bool, logf func(format string, args ...any)) error {
	seen := map[string]bool{}
	for ctx.Err() == nil {
		reqs, err := c.Fetch(ctx, true)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			logf("%v", err)
			select {
			case <-time.After(2 * time.Second):
			case <-ctx.Done():
			}
			continue
		}
		for i := range reqs {
			sr := &reqs[i]
			r, err := p.Open(sr)
			if err != nil {
				logf("ignoring a request: %v", err)
				continue
			}
			if seen[r.ID] {
				continue
			}
			seen[r.ID] = true

			approved := p.AlwaysAllowed(r)
			if !approved {
				approved = decide(r)
			}
			sealed, err := p.Answer(sr, r, approved)
			if err != nil {
				logf("answering %s: %v", r.ID, err)
				continue
			}
			if err := c.Send(ctx, sealed); err != nil {
				logf("%v", err)
			}
		}
	}
	return ctx.Err()
}
