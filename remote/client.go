package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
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
	q := ""
	if !wait {
		q = "?wait=0"
	}
	reqs, _, err := c.fetch(ctx, q)
	return reqs, err
}

// FetchChanged returns the requests waiting for the phone once they are no
// longer as they were at version since, or after a while if they stay so,
// and the version they are at now. Since 0 is before the first request.
func (c *RequesterClient) FetchChanged(ctx context.Context, since uint64) ([]SignedRequest, uint64, error) {
	return c.fetch(ctx, "?since="+strconv.FormatUint(since, 10))
}

func (c *RequesterClient) fetch(ctx context.Context, query string) ([]SignedRequest, uint64, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(c.URL, "/")+"/v1/requests"+query, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, 0, fmt.Errorf("fetching requests: %s: %s", resp.Status, bytes.TrimSpace(body))
	}
	var reqs []SignedRequest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&reqs); err != nil {
		return nil, 0, err
	}
	version, _ := strconv.ParseUint(resp.Header.Get("X-Opcli-Version"), 10, 64)
	return reqs, version, nil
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
	var version uint64
	for ctx.Err() == nil {
		reqs, v, err := c.FetchChanged(ctx, version)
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
		version = v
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

// FetchSnapshot downloads the signed snapshot the daemon passes along. It
// comes as it was exported: check it with OpenSnapshot.
func (c *RequesterClient) FetchSnapshot(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(c.URL, "/")+"/v1/snapshot", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("fetching snapshot: %s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	return io.ReadAll(io.LimitReader(resp.Body, 256<<20))
}
