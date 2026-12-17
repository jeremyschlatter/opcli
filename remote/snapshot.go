// Package remote lets opcli on one Mac read secrets with the approval of a
// phone, which holds the keys and does the decrypting. The Mac sends the
// phone a request (which refs, for what command, on behalf of which agent
// session or terminal tab); the phone resolves the refs in its own copy of
// the 1Password data, shows the request, and on approval sends back only the
// values, encrypted to a key that the requesting Mac made for the one request.
//
// The phone's copy of the data is a Snapshot: the encrypted rows of the
// 1Password app's database, exported on a trusted Mac and signed there, so
// that it can travel by any route without the route being able to change it.
//
// Like package vault, this package has no cgo, so that gomobile can build it.
package remote

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"

	"opcli/vault"
)

// A Snapshot is the encrypted data of some 1Password accounts, as the
// 1Password app on a Mac had it when it was exported. Nothing in it is
// decrypted: it holds no more than that Mac's database does.
type Snapshot struct {
	Created  time.Time         `json:"created"`
	Exporter string            `json:"exporter"` // the host that exported it, to show
	Accounts []SnapshotAccount `json:"accounts"`

	index map[string]*accountIndex // by account UUID; see index
}

type SnapshotAccount struct {
	UUID      string `json:"uuid"`
	Type      string `json:"type"` // I=Individual, F=Family, T=Teams, B=Business
	Email     string `json:"email"`
	SignInURL string `json:"sign_in_url"`
	Shorthand string `json:"shorthand,omitempty"`

	Keysets []vault.Keyset `json:"keysets"`
	Vaults  []vault.Vault  `json:"vaults"`
	Items   []vault.Item   `json:"items"` // not including those in the trash
}

type accountIndex struct {
	primary *vault.Keyset
	keysets map[string]*vault.Keyset
	vaults  map[string]*vault.Vault
	items   map[string][]vault.Item // by vault UUID
}

// index builds the lookups that Source needs, and checks that each account
// has a primary keyset.
func (s *Snapshot) buildIndex() error {
	s.index = make(map[string]*accountIndex)
	for a := range s.Accounts {
		acct := &s.Accounts[a]
		ix := &accountIndex{
			keysets: make(map[string]*vault.Keyset),
			vaults:  make(map[string]*vault.Vault),
			items:   make(map[string][]vault.Item),
		}
		for i := range acct.Keysets {
			k := &acct.Keysets[i]
			ix.keysets[k.KeysetUUID] = k
			if k.EncryptedBy == "mp" {
				ix.primary = k
			}
		}
		if ix.primary == nil {
			return fmt.Errorf("account %s has no primary keyset", acct.UUID)
		}
		for i := range acct.Vaults {
			ix.vaults[acct.Vaults[i].VaultUUID] = &acct.Vaults[i]
		}
		for _, item := range acct.Items {
			ix.items[item.VaultUUID] = append(ix.items[item.VaultUUID], item)
		}
		s.index[acct.UUID] = ix
	}
	return nil
}

func (s *Snapshot) account(uuid string) (*accountIndex, error) {
	if s.index == nil {
		if err := s.buildIndex(); err != nil {
			return nil, err
		}
	}
	ix, ok := s.index[uuid]
	if !ok {
		return nil, fmt.Errorf("account not found: %s", uuid)
	}
	return ix, nil
}

var _ vault.Source = (*Snapshot)(nil)

func (s *Snapshot) PrimaryKeyset(account string) (*vault.Keyset, error) {
	ix, err := s.account(account)
	if err != nil {
		return nil, err
	}
	return ix.primary, nil
}

func (s *Snapshot) Keyset(account, keyset string) (*vault.Keyset, error) {
	ix, err := s.account(account)
	if err != nil {
		return nil, err
	}
	k, ok := ix.keysets[keyset]
	if !ok {
		return nil, fmt.Errorf("keyset not found: %s", keyset)
	}
	return k, nil
}

func (s *Snapshot) Vaults(account string) ([]vault.Vault, error) {
	for _, a := range s.Accounts {
		if a.UUID == account {
			return a.Vaults, nil
		}
	}
	return nil, fmt.Errorf("account not found: %s", account)
}

func (s *Snapshot) Vault(account, vaultUUID string) (*vault.Vault, error) {
	ix, err := s.account(account)
	if err != nil {
		return nil, err
	}
	v, ok := ix.vaults[vaultUUID]
	if !ok {
		return nil, fmt.Errorf("vault not found: %s", vaultUUID)
	}
	return v, nil
}

func (s *Snapshot) Items(account, vaultUUID string) ([]vault.Item, error) {
	ix, err := s.account(account)
	if err != nil {
		return nil, err
	}
	return ix.items[vaultUUID], nil
}

func (s *Snapshot) Item(account, vaultUUID, itemUUID string) (*vault.Item, error) {
	ix, err := s.account(account)
	if err != nil {
		return nil, err
	}
	for i, item := range ix.items[vaultUUID] {
		if item.UUID == itemUUID {
			return &ix.items[vaultUUID][i], nil
		}
	}
	return nil, fmt.Errorf("item not found: %s", itemUUID)
}

// File: a snapshot holds no files yet, only items.
func (s *Snapshot) File(account, documentID string) ([]byte, error) {
	return nil, fmt.Errorf("files are not in snapshots yet: %w", fs.ErrNotExist)
}

// A signed snapshot is this envelope, as JSON. The signature covers
// snapshotContext followed by the payload, which is the snapshot as gzipped
// JSON.
type signedSnapshot struct {
	Format    string `json:"format"`
	Signer    []byte `json:"signer"` // the public key, so that a mismatch can say which
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

const (
	snapshotFormat  = "opcli-snapshot-v1"
	snapshotContext = "opcli snapshot v1\x00"
)

// ErrWrongSigner is what OpenSnapshot fails with when the snapshot is well
// signed, but not by the key it was asked to trust.
var ErrWrongSigner = errors.New("snapshot is signed by a key that is not trusted")

// Sign encodes the snapshot and signs it with the exporter's key.
func (s *Snapshot) Sign(key ed25519.PrivateKey) ([]byte, error) {
	var payload bytes.Buffer
	zw := gzip.NewWriter(&payload)
	if err := json.NewEncoder(zw).Encode(s); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return json.Marshal(signedSnapshot{
		Format:    snapshotFormat,
		Signer:    key.Public().(ed25519.PublicKey),
		Payload:   payload.Bytes(),
		Signature: ed25519.Sign(key, append([]byte(snapshotContext), payload.Bytes()...)),
	})
}

// OpenSnapshot checks that data is a snapshot signed by the trusted key, and
// decodes it. Whether it is newer than the one it replaces is for the caller
// to check, by Created.
func OpenSnapshot(data []byte, trusted ed25519.PublicKey) (*Snapshot, error) {
	var env signedSnapshot
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("not a snapshot: %w", err)
	}
	if env.Format != snapshotFormat {
		return nil, fmt.Errorf("not a snapshot, or of an unknown format: %q", env.Format)
	}
	if !bytes.Equal(env.Signer, trusted) {
		return nil, ErrWrongSigner
	}
	if !ed25519.Verify(trusted, append([]byte(snapshotContext), env.Payload...), env.Signature) {
		return nil, errors.New("snapshot signature is not valid")
	}

	zr, err := gzip.NewReader(bytes.NewReader(env.Payload))
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("snapshot payload: %w", err)
	}
	if err := s.buildIndex(); err != nil {
		return nil, err
	}
	return &s, nil
}
