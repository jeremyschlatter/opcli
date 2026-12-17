package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"opcli/remote"
	"opcli/vault"
)

// remoteFixture is a requester and a phone paired with each other, the phone
// holding a snapshot of the test database and its accounts' keys.
type remoteFixture struct {
	requesterKey ed25519.PrivateKey
	phone        *remote.Phone
}

func newRemoteFixture(t *testing.T) *remoteFixture {
	t.Helper()
	testDB, err := CreateTestDatabase(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", testDB.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// The exporting Mac signs the snapshot; the phone trusts its key.
	_, exporterKey, _ := ed25519.GenerateKey(rand.Reader)
	snap, err := exportSnapshot(db)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := snap.Sign(exporterKey)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := remote.OpenSnapshot(signed, exporterKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}

	// The phone's keys: each account's primary symmetric key, as the
	// account password and Secret Key decrypt it.
	keys := map[string][]byte{}
	for _, acct := range testDB.Accounts {
		keyset, err := getPrimaryKeyset(db, acct.UUID)
		if err != nil {
			t.Fatal(err)
		}
		jwk, err := vault.DecryptPBES2(&keyset.EncSymKey, acct.SecretKey, acct.Password, acct.Email)
		if err != nil {
			t.Fatal(err)
		}
		if keys[acct.UUID], err = vault.ExtractSymmetricKey(jwk); err != nil {
			t.Fatal(err)
		}
	}

	_, requesterKey, _ := ed25519.GenerateKey(rand.Reader)
	_, phoneKey, _ := ed25519.GenerateKey(rand.Reader)
	return &remoteFixture{
		requesterKey: requesterKey,
		phone: &remote.Phone{
			Identity:       phoneKey,
			Requester:      requesterKey.Public().(ed25519.PublicKey),
			Snapshot:       opened,
			Keys:           keys,
			DefaultAccount: testDB.AccountUUID,
		},
	}
}

func (f *remoteFixture) request(t *testing.T, command string, refs ...string) *remote.PendingRequest {
	t.Helper()
	p, err := remote.NewRequest(remote.Request{
		Host:    "mini",
		Command: command,
		Refs:    refs,
		Scope:   remote.Scope{Agent: "claude", Title: "Remote approval", Started: time.Now()},
	}, f.requesterKey)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// answer has the phone open and answer a request, and the requester open
// the reply.
func (f *remoteFixture) answer(t *testing.T, p *remote.PendingRequest, approve bool) *remote.Reply {
	t.Helper()
	r, err := f.phone.Open(&p.Signed)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := f.phone.Answer(&p.Signed, r, approve)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := p.OpenReply(sealed, f.phone.Identity.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func TestRemote_ReadApproved(t *testing.T) {
	f := newRemoteFixture(t)
	refs := []string{
		"op://Private/Test Login/password",
		"op://work:Shared/Robot Token/token",
		"op://Private/No Such Item/password",
	}
	reply := f.answer(t, f.request(t, "read", refs...), true)
	if !reply.Approved {
		t.Fatal("reply not approved")
	}
	if got := reply.Values[refs[0]]; got != "secret123" {
		t.Errorf("%s = %q", refs[0], got)
	}
	if got := reply.Values[refs[1]]; got != "robot-token-789" {
		t.Errorf("%s = %q", refs[1], got)
	}
	if _, ok := reply.Values[refs[2]]; ok || reply.Errors[refs[2]] == "" {
		t.Errorf("%s: want an error, got values %v errors %v", refs[2], reply.Values, reply.Errors)
	}
}

func TestRemote_Denied(t *testing.T) {
	f := newRemoteFixture(t)
	reply := f.answer(t, f.request(t, "read", "op://Private/Test Login/password"), false)
	if reply.Approved || len(reply.Values) != 0 {
		t.Errorf("denied reply has approved=%v values=%v", reply.Approved, reply.Values)
	}
}

func TestRemote_AlwaysAllowed(t *testing.T) {
	f := newRemoteFixture(t)
	for _, c := range []struct {
		command string
		refs    []string
		want    bool
	}{
		{"read", []string{"op://work:Shared/Robot Token/token"}, true},
		{"read", []string{"op://work:Shared/Quoted/token"}, true},
		{"read", []string{"op://work:Shared/Run Only/token"}, false},
		{"run", []string{"op://work:Shared/Run Only/token"}, true},
		{"read", []string{"op://work:Shared/Robot Token/token", "op://work:Shared/Work Login/password"}, false},
		{"read", []string{"op://Private/Test Login/password"}, false},
		{"read", nil, false},
	} {
		r, err := f.phone.Open(&f.request(t, c.command, c.refs...).Signed)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.phone.AlwaysAllowed(r); got != c.want {
			t.Errorf("%s %v: always allowed = %v, want %v", c.command, c.refs, got, c.want)
		}
	}
}

func TestRemote_Tampering(t *testing.T) {
	f := newRemoteFixture(t)
	phonePub := f.phone.Identity.Public().(ed25519.PublicKey)

	// A request signed by anything but the paired requester is refused.
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	p, err := remote.NewRequest(remote.Request{Command: "read", Refs: []string{"op://Private/Test Login/password"}}, stranger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.phone.Open(&p.Signed); err == nil {
		t.Error("phone opened a request from an unpaired requester")
	}

	// A request whose body is changed after signing is refused.
	p = f.request(t, "read", "op://Private/Test Login/username")
	tampered := p.Signed
	tampered.Request = []byte(string(p.Signed.Request[:len(p.Signed.Request)-1]) + " }")
	if _, err := f.phone.Open(&tampered); err == nil {
		t.Error("phone opened a request changed after signing")
	}

	// A reply to one request can't pass for the reply to another, even
	// with its request ID changed.
	p1 := f.request(t, "read", "op://Private/Test Login/password")
	p2 := f.request(t, "read", "op://Private/Test Login/username")
	r1, err := f.phone.Open(&p1.Signed)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := f.phone.Answer(&p1.Signed, r1, true)
	if err != nil {
		t.Fatal(err)
	}
	moved := *sealed
	moved.RequestID = p2.ID
	if _, err := p2.OpenReply(&moved, phonePub); err == nil {
		t.Error("requester accepted the reply to another request")
	}

	// A reply that isn't signed by the paired phone is refused.
	if _, err := p1.OpenReply(sealed, stranger.Public().(ed25519.PublicKey)); err == nil {
		t.Error("requester accepted a reply not signed by the paired phone")
	}
	if _, err := p1.OpenReply(sealed, phonePub); err != nil {
		t.Errorf("the genuine reply: %v", err)
	}
}

func TestRemote_SnapshotSignature(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	snap := &remote.Snapshot{Created: time.Now(), Accounts: []remote.SnapshotAccount{{
		UUID:    "a",
		Keysets: []vault.Keyset{{KeysetUUID: "k", EncryptedBy: "mp"}},
	}}}
	signed, err := snap.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remote.OpenSnapshot(signed, key.Public().(ed25519.PublicKey)); err != nil {
		t.Errorf("genuine snapshot: %v", err)
	}
	if _, err := remote.OpenSnapshot(signed, other.Public().(ed25519.PublicKey)); !errors.Is(err, remote.ErrWrongSigner) {
		t.Errorf("snapshot from an untrusted exporter: %v", err)
	}
	// Flip a bit of the payload: the signature no longer holds.
	var env map[string]any
	if err := json.Unmarshal(signed, &env); err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.StdEncoding.DecodeString(env["payload"].(string))
	payload[len(payload)/2] ^= 1
	env["payload"] = payload
	forged, _ := json.Marshal(env)
	if _, err := remote.OpenSnapshot(forged, key.Public().(ed25519.PublicKey)); err == nil || err.Error() != "snapshot signature is not valid" {
		t.Errorf("snapshot changed after signing: %v", err)
	}
}

// The whole of it: opcli in remote mode asks the daemon, which asks the
// phone over HTTP, which answers from its snapshot.
func TestRemote_EndToEnd(t *testing.T) {
	bin, err := buildTestBinary()
	if err != nil {
		t.Fatal(err)
	}
	f := newRemoteFixture(t)

	// A short directory: a unix socket's path can't be long.
	dir, err := os.MkdirTemp("", "opr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	d := newRemoteDaemon(f.requesterKey, f.phone.Identity.Public().(ed25519.PublicKey))
	d.phoneTimeout = 10 * time.Second
	var mu sync.Mutex
	scopeKey := "scope-1"
	now := time.Now()
	d.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	d.scopeOf = func(int) (*scope, error) {
		mu.Lock()
		defer mu.Unlock()
		return &scope{key: scopeKey, agent: "claude", tdev: -1, started: now}, nil
	}

	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "agent.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go d.serveAgents(l)
	srv := httptest.NewServer(d.phoneHandler())
	t.Cleanup(srv.Close)

	// The phone: answers as approve says, and counts the prompts.
	approve, prompts := true, 0
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go f.phone.Serve(ctx, &remote.RequesterClient{URL: srv.URL}, func(*remote.Request) bool {
		mu.Lock()
		defer mu.Unlock()
		prompts++
		return approve
	}, t.Logf)

	run := func(args ...string) (stdout, stderr string, code int) {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(cleanEnv(), "OPCLI_REMOTE=1", "OPCLI_REMOTE_DIR="+dir, "OPCLI_TEST_DATA_DIR="+dir, "P=op://Private/Test Login/password")
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return out.String(), errOut.String(), code
	}
	set := func(fn func()) { mu.Lock(); defer mu.Unlock(); fn() }
	expect := func(name string, wantOut string, wantCode, wantPrompts int, args ...string) {
		t.Helper()
		set(func() { prompts = 0 })
		out, errOut, code := run(args...)
		mu.Lock()
		got := prompts
		mu.Unlock()
		if out != wantOut || code != wantCode || got != wantPrompts {
			t.Errorf("%s: stdout %q, exit %d, %d prompt(s); want %q, exit %d, %d prompt(s)\nstderr: %s",
				name, out, code, got, wantOut, wantCode, wantPrompts, errOut)
		}
	}

	login := "op://Private/Test Login/password"
	expect("first read", "secret123\n", 0, 1, "read", login)
	expect("read again, same scope", "secret123\n", 0, 0, "read", login)
	expect("run, same scope", "secret123\n", 0, 0, "run", "--no-masking", "--", "sh", "-c", "echo $P")
	set(func() { scopeKey = "scope-2" })
	expect("read from another scope", "secret123\n", 0, 1, "read", login)
	expect("always-allowed ref", "robot-token-789\n", 0, 0, "read", "op://work:Shared/Robot Token/token")

	set(func() { now = now.Add(sessionInactivityMax + time.Minute) })
	set(func() { approve = false })
	expect("read after 10 idle minutes, declined", "", exitAuthRefused, 1, "read", login)

	set(func() { approve = true })
	_, stderr, code := run("read", "op://Private/No Such Item/password")
	if code != 1 || !strings.Contains(stderr, "No Such Item") {
		t.Errorf("approved read of a ref that isn't there: exit %d, stderr %s", code, stderr)
	}
	if _, stderr, code := run("list"); code != 1 || !strings.Contains(stderr, "remote mode") {
		t.Errorf("list in remote mode: exit %d, stderr %s", code, stderr)
	}
}

// TestRemote_WriteDemo writes what it takes to try remote approval by hand,
// against the test database, into $OPCLI_REMOTE_DEMO_DIR: see
// scripts/remote-demo.
func TestRemote_WriteDemo(t *testing.T) {
	dir := os.Getenv("OPCLI_REMOTE_DEMO_DIR")
	if dir == "" {
		t.Skip("OPCLI_REMOTE_DEMO_DIR not set")
	}
	testDB, err := CreateTestDatabase(t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", testDB.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	_, exporterKey, _ := ed25519.GenerateKey(rand.Reader)
	snap, err := exportSnapshot(db)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := snap.Sign(exporterKey)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string][]byte{}
	for _, acct := range testDB.Accounts {
		keyset, err := getPrimaryKeyset(db, acct.UUID)
		if err != nil {
			t.Fatal(err)
		}
		jwk, err := vault.DecryptPBES2(&keyset.EncSymKey, acct.SecretKey, acct.Password, acct.Email)
		if err != nil {
			t.Fatal(err)
		}
		if keys[acct.UUID], err = vault.ExtractSymmetricKey(jwk); err != nil {
			t.Fatal(err)
		}
	}
	keysJSON, _ := json.Marshal(keys)
	for name, data := range map[string][]byte{
		"snapshot.json": signed,
		"exporter.pub":  []byte(base64.StdEncoding.EncodeToString(exporterKey.Public().(ed25519.PublicKey)) + "\n"),
		"keys.json":     keysJSON,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
