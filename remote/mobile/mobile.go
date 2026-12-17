// Package mobile is the phone's side of opcli's remote approval (see package
// remote), in the shape gomobile can bind for the iOS app: strings, byte
// slices and JSON across the boundary. The app keeps the secrets (the
// phone's identity key and the accounts' keys) in its keychain and hands
// them in; this package keeps only the snapshot on disk, which is encrypted
// already.
//
// Build the framework with `make ios-framework`.
package mobile

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"opcli/remote"
)

// NewIdentity makes a new identity key for the phone, returned as its seed.
func NewIdentity() ([]byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return priv.Seed(), nil
}

// PublicKey gives the public half of an identity seed, as base64: what the
// Mac's `opcli remote serve --phone-key` file holds.
func PublicKey(seed []byte) (string, error) {
	if len(seed) != ed25519.SeedSize {
		return "", errors.New("bad identity seed")
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return base64.StdEncoding.EncodeToString(pub), nil
}

// Pairing is what the phone needs to know to answer a Mac. It is given as
// JSON, base64 for the keys.
type pairing struct {
	URL       string `json:"url"`       // the Mac's daemon, e.g. http://mac-mini:7577
	Requester string `json:"requester"` // the Mac's requester public key
	Exporter  string `json:"exporter"`  // the public key that signs snapshots
	// Keys are the accounts' primary symmetric keys, by account UUID.
	Keys           map[string]string `json:"keys"`
	DefaultAccount string            `json:"default_account,omitempty"`
}

type parsedPairing struct {
	url            string
	requester      ed25519.PublicKey
	exporter       ed25519.PublicKey
	keys           map[string][]byte
	defaultAccount string
}

func parsePairing(data string) (*parsedPairing, error) {
	var p pairing
	if err := json.Unmarshal([]byte(data), &p); err != nil {
		return nil, fmt.Errorf("pairing: %w", err)
	}
	if p.URL == "" {
		return nil, errors.New("pairing: no url")
	}
	pub := func(name, s string) (ed25519.PublicKey, error) {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("pairing: bad %s key", name)
		}
		return b, nil
	}
	out := &parsedPairing{url: p.URL, defaultAccount: p.DefaultAccount, keys: map[string][]byte{}}
	var err error
	if out.requester, err = pub("requester", p.Requester); err != nil {
		return nil, err
	}
	if out.exporter, err = pub("exporter", p.Exporter); err != nil {
		return nil, err
	}
	if len(p.Keys) == 0 {
		return nil, errors.New("pairing: no account keys")
	}
	for account, k := range p.Keys {
		b, err := base64.StdEncoding.DecodeString(k)
		if err != nil {
			return nil, fmt.Errorf("pairing: bad key for account %s", account)
		}
		out.keys[account] = b
	}
	return out, nil
}

// CheckPairing reports what is wrong with pairing JSON, if anything.
func CheckPairing(data string) error {
	_, err := parsePairing(data)
	return err
}

// Phone answers one paired Mac. Its methods may be called from any thread;
// Wait blocks, so call it off the main one.
type Phone struct {
	dir     string
	pairing *parsedPairing
	client  *remote.RequesterClient

	mu       sync.Mutex
	phone    *remote.Phone
	waiting  map[string]*waitingRequest // opened, not yet answered, by ID
	answered map[string]time.Time       // when, by request ID
	version  uint64
	cancel   context.CancelFunc
}

type waitingRequest struct {
	signed *remote.SignedRequest
	req    *remote.Request
}

// NewPhone sets up the phone for the paired Mac. The snapshot is kept in
// dir. If there is one there already, it is loaded; if not, call
// UpdateSnapshot before answering.
func NewPhone(dir string, identitySeed []byte, pairingJSON string) (*Phone, error) {
	if len(identitySeed) != ed25519.SeedSize {
		return nil, errors.New("bad identity seed")
	}
	pp, err := parsePairing(pairingJSON)
	if err != nil {
		return nil, err
	}
	p := &Phone{
		dir:     dir,
		pairing: pp,
		client:  &remote.RequesterClient{URL: pp.url},
		phone: &remote.Phone{
			Identity:       ed25519.NewKeyFromSeed(identitySeed),
			Requester:      pp.requester,
			Keys:           pp.keys,
			DefaultAccount: pp.defaultAccount,
		},
		waiting:  map[string]*waitingRequest{},
		answered: map[string]time.Time{},
	}
	data, err := os.ReadFile(p.snapshotPath())
	switch {
	case err == nil:
		snap, err := remote.OpenSnapshot(data, pp.exporter)
		if err != nil {
			return nil, fmt.Errorf("the saved snapshot: %w", err)
		}
		p.phone.Snapshot = snap
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	return p, nil
}

func (p *Phone) snapshotPath() string { return filepath.Join(p.dir, "snapshot") }

// SnapshotInfo describes the loaded snapshot as JSON (see snapshotInfo), or
// returns "" if there is none.
func (p *Phone) SnapshotInfo() string {
	p.mu.Lock()
	snap := p.phone.Snapshot
	p.mu.Unlock()
	if snap == nil {
		return ""
	}
	info := snapshotInfo{Created: snap.Created, Exporter: snap.Exporter}
	for _, a := range snap.Accounts {
		info.Accounts = append(info.Accounts, accountInfo{
			UUID: a.UUID, Email: a.Email, SignInURL: a.SignInURL,
			Vaults: len(a.Vaults), Items: len(a.Items),
			HasKey: p.pairing.keys[a.UUID] != nil,
		})
	}
	b, _ := json.Marshal(info)
	return string(b)
}

type snapshotInfo struct {
	Created  time.Time     `json:"created"`
	Exporter string        `json:"exporter"`
	Accounts []accountInfo `json:"accounts"`
}

type accountInfo struct {
	UUID      string `json:"uuid"`
	Email     string `json:"email"`
	SignInURL string `json:"sign_in_url"`
	Vaults    int    `json:"vaults"`
	Items     int    `json:"items"`
	HasKey    bool   `json:"has_key"`
}

// UpdateSnapshot fetches the snapshot from the Mac and, if it is signed by
// the exporter and no older than the one loaded, loads and saves it. It
// reports whether the snapshot changed.
func (p *Phone) UpdateSnapshot() (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	data, err := p.client.FetchSnapshot(ctx)
	if err != nil {
		return false, err
	}
	snap, err := remote.OpenSnapshot(data, p.pairing.exporter)
	if err != nil {
		return false, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if old := p.phone.Snapshot; old != nil {
		// The Mac passes the snapshot along but can't sign one, so it could
		// still serve an old one, to bring back a secret since changed.
		if snap.Created.Before(old.Created) {
			return false, fmt.Errorf("the Mac offered a snapshot from %s, older than the one this phone has (%s)",
				snap.Created.Format(time.RFC3339), old.Created.Format(time.RFC3339))
		}
		if snap.Created.Equal(old.Created) {
			return false, nil
		}
	}
	if err := os.MkdirAll(p.dir, 0700); err != nil {
		return false, err
	}
	tmp := p.snapshotPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, p.snapshotPath()); err != nil {
		return false, err
	}
	p.phone = &remote.Phone{
		Identity:       p.phone.Identity,
		Requester:      p.phone.Requester,
		Snapshot:       snap,
		Keys:           p.phone.Keys,
		DefaultAccount: p.phone.DefaultAccount,
	}
	return true, nil
}

// requestView is a request as the app shows it.
type requestView struct {
	ID      string       `json:"id"`
	Created time.Time    `json:"created"`
	Host    string       `json:"host"`
	Command string       `json:"command"`
	Refs    []string     `json:"refs"`
	Scope   remote.Scope `json:"scope"`
	Invoker string       `json:"invoker,omitempty"`
	// Problem is set if the request can't be answered as it should, say
	// because there is no snapshot yet; the app can still decline it.
	Problem string `json:"problem,omitempty"`
}

// Wait waits, for up to half a minute, for the requests waiting for you to
// change, and returns them all, as a JSON array of requestView, oldest
// first. Requests whose refs are all always allowed are answered on the way
// and not returned. Cancel ends a Wait early, with an error.
func (p *Phone) Wait() (string, error) {
	ctx, cancel := context.WithCancel(context.Background())
	p.mu.Lock()
	if p.cancel != nil {
		p.cancel()
	}
	p.cancel = cancel
	since := p.version
	p.mu.Unlock()
	defer cancel()

	signed, version, err := p.client.FetchChanged(ctx, since)
	if err != nil {
		return "", err
	}

	var views []requestView
	var autoAnswer []*waitingRequest
	p.mu.Lock()
	p.version = version
	p.pruneAnsweredLocked()
	waiting := map[string]*waitingRequest{}
	for i := range signed {
		sr := &signed[i]
		r, err := remote.OpenRequest(sr, p.phone.Requester, time.Now())
		if err != nil {
			continue // not from the paired Mac, or too old: not for you to see
		}
		if _, done := p.answered[r.ID]; done {
			continue
		}
		w := &waitingRequest{signed: sr, req: r}
		if p.phone.Snapshot != nil && p.phone.AlwaysAllowed(r) {
			autoAnswer = append(autoAnswer, w)
			continue
		}
		waiting[r.ID] = w
		v := requestView{
			ID: r.ID, Created: r.Created, Host: r.Host, Command: r.Command,
			Refs: r.Refs, Scope: r.Scope, Invoker: r.Invoker,
		}
		if p.phone.Snapshot == nil {
			v.Problem = "This phone has no snapshot yet, so it can only decline."
		}
		views = append(views, v)
	}
	p.waiting = waiting
	p.mu.Unlock()

	for _, w := range autoAnswer {
		p.answer(w, true) // if it fails, it will come round again
	}

	sortViews(views)
	if views == nil {
		views = []requestView{}
	}
	b, err := json.Marshal(views)
	return string(b), err
}

func sortViews(v []requestView) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j].Created.Before(v[j-1].Created); j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// Cancel ends a Wait in progress.
func (p *Phone) Cancel() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cancel != nil {
		p.cancel()
		p.cancel = nil
	}
}

// Answer approves or declines a request that Wait returned. Approving
// decrypts the refs here and sends their values, sealed to the request.
func (p *Phone) Answer(id string, approved bool) error {
	p.mu.Lock()
	w, ok := p.waiting[id]
	p.mu.Unlock()
	if !ok {
		return errors.New("that request is no longer waiting")
	}
	return p.answer(w, approved)
}

func (p *Phone) answer(w *waitingRequest, approved bool) error {
	// Under the lock, since remote.Phone caches keychains as it goes.
	p.mu.Lock()
	var sealed *remote.SealedReply
	var err error
	if approved && p.phone.Snapshot == nil {
		err = errors.New("this phone has no snapshot yet")
	} else {
		sealed, err = p.phone.Answer(w.signed, w.req, approved)
	}
	p.mu.Unlock()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := p.client.Send(ctx, sealed); err != nil {
		return err
	}
	p.mu.Lock()
	delete(p.waiting, w.req.ID)
	p.answered[w.req.ID] = time.Now()
	p.mu.Unlock()
	return nil
}

func (p *Phone) pruneAnsweredLocked() {
	for id, at := range p.answered {
		if time.Since(at) > remote.MaxRequestAge+time.Minute {
			delete(p.answered, id)
		}
	}
}
