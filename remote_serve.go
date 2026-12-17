package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"opcli/remote"
)

// The remote daemon runs on the Mac that wants secrets but doesn't hold the
// keys (see package remote). opcli, in remote mode, asks it for refs over a
// unix socket; it passes what it can't answer from approvals it already has
// on to the phone, and keeps what the phone approves, in memory only, under
// the same rules as opcli's own approvals: for one agent session or terminal
// tab, until 10 minutes pass without a read, and for 12 hours at most.
//
// The phone talks to it over HTTP, which should be reachable only over the
// tailnet: GET /v1/requests to fetch requests waiting for it, POST
// /v1/replies to answer one,
// GET /v1/snapshot for the latest snapshot. Requests are signed by the daemon and replies
// by the phone, so neither has to trust the network for anything but
// staying up. (Anything on the network can see the requests, though:
// which refs, and the title of the session that wants them.)

// agentRequest is what opcli asks the daemon, as one line of JSON.
type agentRequest struct {
	Command     string   `json:"command"`
	Refs        []string `json:"refs"`
	AutoAccount bool     `json:"auto_account,omitempty"`
	Invoker     string   `json:"invoker,omitempty"`
}

// agentResponse is the daemon's answer. Refused means the phone said no, or
// didn't answer in time.
type agentResponse struct {
	Values  map[string]string `json:"values,omitempty"`
	Errors  map[string]string `json:"errors,omitempty"`
	Refused string            `json:"refused,omitempty"` // why, if refused
	Error   string            `json:"error,omitempty"`
}

type remoteDaemon struct {
	identity ed25519.PrivateKey
	phone    ed25519.PublicKey
	host     string
	// snapshotPath is the signed snapshot served to the phone, read anew for
	// each fetch so that it can be replaced while the daemon runs.
	snapshotPath string
	// scopeOf finds the scope of the process at the other end of a
	// connection, by its pid. Tests replace it.
	scopeOf func(pid int) (*scope, error)
	// phoneTimeout is how long a request waits for the phone.
	phoneTimeout time.Duration
	now          func() time.Time

	mu        sync.Mutex
	pending   map[string]*pendingRemote // by request ID
	changed   chan struct{}             // closed when a request is added or goes, for long polls
	version   uint64                    // counts those changes
	approvals map[string]*remoteApproval
}

type pendingRemote struct {
	req  *remote.PendingRequest
	done chan *remote.Reply
}

type remoteApproval struct {
	value      string
	scopeKey   string
	created    time.Time
	lastAccess time.Time
}

func newRemoteDaemon(identity ed25519.PrivateKey, phone ed25519.PublicKey) *remoteDaemon {
	host, _ := os.Hostname()
	return &remoteDaemon{
		identity:     identity,
		phone:        phone,
		host:         host,
		scopeOf:      scopeOfProcess,
		phoneTimeout: 2 * time.Minute,
		now:          time.Now,
		pending:      map[string]*pendingRemote{},
		changed:      make(chan struct{}),
		// Not 0, nor what a phone saw from an earlier run of the daemon.
		version:   uint64(time.Now().UnixNano()),
		approvals: map[string]*remoteApproval{},
	}
}

func approvalKey(scopeKey string, autoAccount bool, ref string) string {
	return fmt.Sprintf("%s\x00%v\x00%s", scopeKey, autoAccount, ref)
}

// expire drops approvals that have lapsed. Call with d.mu held.
func (d *remoteDaemon) expire() {
	now := d.now()
	for k, a := range d.approvals {
		gone := isRealScopeKey(a.scopeKey) && !scopeKeyLive(a.scopeKey) // the agent or tab has ended
		if gone || now.Sub(a.lastAccess) > sessionInactivityMax || now.Sub(a.created) > sessionAbsoluteMax {
			delete(d.approvals, k)
		}
	}
}

// isRealScopeKey reports whether a scope key names a process (pid-start
// time), as opposed to a test's made-up key.
func isRealScopeKey(key string) bool {
	var pid int
	var sec, usec int64
	n, _ := fmt.Sscanf(key, "%d-%d-%d", &pid, &sec, &usec)
	return n == 3
}

// handle answers one request from opcli, made by the process pid.
func (d *remoteDaemon) handle(ctx context.Context, pid int, ar *agentRequest) *agentResponse {
	sc, err := d.scopeOf(pid)
	if err != nil {
		return &agentResponse{Error: err.Error()}
	}

	resp := &agentResponse{Values: map[string]string{}}
	var missing []string
	d.mu.Lock()
	d.expire()
	now := d.now()
	for _, ref := range ar.Refs {
		if a, ok := d.approvals[approvalKey(sc.key, ar.AutoAccount, ref)]; ok {
			a.lastAccess = now
			resp.Values[ref] = a.value
		} else {
			missing = append(missing, ref)
		}
	}
	d.mu.Unlock()
	if len(missing) == 0 {
		return resp
	}

	title, _ := sc.describe()
	pr, err := remote.NewRequest(remote.Request{
		Host:        d.host,
		Command:     ar.Command,
		Refs:        missing,
		AutoAccount: ar.AutoAccount,
		Scope:       remote.Scope{Agent: sc.agent, Title: title, Started: sc.started},
		Invoker:     ar.Invoker,
	}, d.identity)
	if err != nil {
		return &agentResponse{Error: err.Error()}
	}
	p := &pendingRemote{req: pr, done: make(chan *remote.Reply, 1)}
	d.mu.Lock()
	d.pending[pr.ID] = p
	d.notifyLocked()
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.pending, pr.ID)
		d.notifyLocked()
		d.mu.Unlock()
	}()

	var reply *remote.Reply
	select {
	case reply = <-p.done:
	case <-time.After(d.phoneTimeout):
		return &agentResponse{Refused: "the phone did not answer in time"}
	case <-ctx.Done():
		return &agentResponse{Refused: "gave up waiting for the phone"}
	}
	if !reply.Approved {
		return &agentResponse{Refused: "declined on the phone"}
	}

	d.mu.Lock()
	now = d.now()
	for ref, value := range reply.Values {
		resp.Values[ref] = value
		d.approvals[approvalKey(sc.key, ar.AutoAccount, ref)] = &remoteApproval{
			value: value, scopeKey: sc.key, created: now, lastAccess: now,
		}
	}
	d.mu.Unlock()
	resp.Errors = reply.Errors
	return resp
}

// notifyLocked wakes the phone's long polls: the waiting requests changed.
func (d *remoteDaemon) notifyLocked() {
	d.version++
	close(d.changed)
	d.changed = make(chan struct{})
}

// serveAgents answers opcli's requests on the unix socket.
func (d *remoteDaemon) serveAgents(l *net.UnixListener) error {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return err
		}
		go func() {
			defer conn.Close()
			pid, err := peerPID(conn)
			if err != nil {
				json.NewEncoder(conn).Encode(&agentResponse{Error: err.Error()})
				return
			}
			var ar agentRequest
			if err := json.NewDecoder(conn).Decode(&ar); err != nil {
				json.NewEncoder(conn).Encode(&agentResponse{Error: "bad request: " + err.Error()})
				return
			}
			// Stop waiting for the phone if opcli goes away.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				io.Copy(io.Discard, conn)
				cancel()
			}()
			json.NewEncoder(conn).Encode(d.handle(ctx, pid, &ar))
		}()
	}
}

// peerPID is the pid of the process at the other end of a unix socket.
func peerPID(conn *net.UnixConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		pid, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); err != nil {
		return 0, err
	}
	return pid, sockErr
}

// phoneHandler serves the phone.
func (d *remoteDaemon) phoneHandler() http.Handler {
	mux := http.NewServeMux()
	// Long poll. With ?since=V (a version from the X-Opcli-Version header of
	// an earlier answer), it waits until the waiting requests are no longer
	// as they were at V; without it, until there are any. ?wait=0 answers at
	// once.
	mux.HandleFunc("GET /v1/requests", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		since, hasSince := uint64(0), q.Has("since")
		if hasSince {
			var err error
			if since, err = strconv.ParseUint(q.Get("since"), 10, 64); err != nil {
				http.Error(w, "bad since", http.StatusBadRequest)
				return
			}
		}
		deadline := time.After(25 * time.Second)
		for {
			d.mu.Lock()
			reqs := []remote.SignedRequest{}
			for _, p := range d.pending {
				reqs = append(reqs, p.req.Signed)
			}
			changed, version := d.changed, d.version
			d.mu.Unlock()
			ready := len(reqs) > 0
			if hasSince {
				ready = version != since
			}
			if !ready && q.Get("wait") != "0" {
				select {
				case <-changed:
					continue
				case <-deadline:
				case <-r.Context().Done():
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Opcli-Version", strconv.FormatUint(version, 10))
			json.NewEncoder(w).Encode(reqs)
			return
		}
	})
	// The snapshot is passed along as it is: the phone checks its signature
	// against the exporter's key, so the daemon need not be trusted with it.
	mux.HandleFunc("GET /v1/snapshot", func(w http.ResponseWriter, r *http.Request) {
		if d.snapshotPath == "" {
			http.Error(w, "this daemon has no snapshot (see --snapshot)", http.StatusNotFound)
			return
		}
		f, err := os.Open(d.snapshotPath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		http.ServeContent(w, r, "", info.ModTime(), f)
	})
	mux.HandleFunc("POST /v1/replies", func(w http.ResponseWriter, r *http.Request) {
		var sealed remote.SealedReply
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&sealed); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		d.mu.Lock()
		p, ok := d.pending[sealed.RequestID]
		d.mu.Unlock()
		if !ok {
			http.Error(w, "no such request waiting", http.StatusNotFound)
			return
		}
		reply, err := p.req.OpenReply(&sealed, d.phone)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		select {
		case p.done <- reply:
		default: // answered already
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// remoteSocketPath is where the daemon listens for opcli.
func remoteSocketPath() (string, error) {
	dir, err := remoteDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "agent.sock"), nil
}

func cmdRemoteServe(args []string) error {
	var listen, phoneKeyPath, snapshotPath string
	for i := 0; i+1 < len(args); i += 2 {
		switch args[i] {
		case "--listen":
			listen = args[i+1]
		case "--phone-key":
			phoneKeyPath = args[i+1]
		case "--snapshot":
			snapshotPath = args[i+1]
		default:
			return fmt.Errorf("unknown flag %s\n\n%s", args[i], remoteUsage)
		}
	}
	if listen == "" || phoneKeyPath == "" || len(args)%2 != 0 {
		return errors.New(remoteUsage)
	}
	identity, err := loadOrCreateKey("requester.key")
	if err != nil {
		return err
	}
	phone, err := readPublicKey(phoneKeyPath)
	if err != nil {
		return err
	}
	d := newRemoteDaemon(identity, phone)
	d.snapshotPath = snapshotPath
	if dir, err := remoteDir(); err == nil {
		os.WriteFile(filepath.Join(dir, "requester.pub"), []byte(publicKeyString(identity)+"\n"), 0644)
	}

	sock, err := remoteSocketPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(sock), 0700); err != nil {
		return err
	}
	os.Remove(sock)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return err
	}
	if err := os.Chmod(sock, 0600); err != nil {
		return err
	}

	log.Printf("opcli remote: listening for opcli on %s and for the phone on %s", sock, listen)
	log.Printf("opcli remote: this Mac's requester key, for the phone to trust, is in %s", filepath.Join(filepath.Dir(sock), "requester.pub"))
	errc := make(chan error, 2)
	go func() { errc <- d.serveAgents(l) }()
	go func() { errc <- http.ListenAndServe(listen, d.phoneHandler()) }()
	return <-errc
}
