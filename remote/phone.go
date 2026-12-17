package remote

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"

	"opcli/vault"
)

// Phone is the side that holds the keys: it answers requests from the
// paired requester out of its own snapshot. Nothing in a request is used to
// find data except the refs themselves, so a requester can't steer the phone
// to read something other than what the request shows.
type Phone struct {
	Identity  ed25519.PrivateKey // the phone's, which the requester pinned
	Requester ed25519.PublicKey  // the paired requester's identity key
	Snapshot  *Snapshot
	// Keys are the accounts' primary symmetric keys (what the account
	// password unlocks), by account UUID.
	Keys map[string][]byte
	// DefaultAccount is the UUID of the account that refs naming none are
	// in; "" for the snapshot's first.
	DefaultAccount string

	keychains map[string]*vault.Keychain
}

// Open checks a signed request (see OpenRequest).
func (p *Phone) Open(sr *SignedRequest) (*Request, error) {
	return OpenRequest(sr, p.Requester, time.Now())
}

// Answer makes the reply to an opened request: a refusal, or, if approved,
// the values of its refs. A ref that can't be read gets an error in the
// reply rather than failing the whole of it, so the requester can say which.
func (p *Phone) Answer(sr *SignedRequest, r *Request, approved bool) (*SealedReply, error) {
	reply := &Reply{RequestID: r.ID, Approved: approved}
	if approved {
		for _, ref := range r.Refs {
			value, err := p.Resolve(ref, r.AutoAccount)
			if err != nil {
				if reply.Errors == nil {
					reply.Errors = map[string]string{}
				}
				reply.Errors[ref] = err.Error()
				continue
			}
			if reply.Values == nil {
				reply.Values = map[string]string{}
			}
			reply.Values[ref] = value
		}
	}
	return SealReply(sr, r, reply, p.Identity)
}

// AlwaysAllowed reports whether every ref of the request is one that its
// vault always allows for the request's command (see
// vault.AlwaysAllowedTitle), so that it needs no approval.
func (p *Phone) AlwaysAllowed(r *Request) bool {
	if len(r.Refs) == 0 {
		return false
	}
	for _, ref := range r.Refs {
		account, vaultName, _, _, _, err := vault.ParseRef(ref)
		if err != nil {
			return false
		}
		k, vaultUUID, err := p.findVault(account, vaultName, r.AutoAccount)
		if err != nil {
			return false
		}
		note, err := k.AlwaysAllowedNote(vaultUUID)
		if err != nil || !vault.NoteAllows(note, r.Command, ref) {
			return false
		}
	}
	return true
}

// Resolve reads one op:// ref from the snapshot.
func (p *Phone) Resolve(ref string, autoAccount bool) (string, error) {
	account, vaultName, itemName, sectionName, fieldName, err := vault.ParseRef(ref)
	if err != nil {
		return "", err
	}
	k, vaultUUID, err := p.findVault(account, vaultName, autoAccount)
	if err != nil {
		return "", err
	}
	return k.Resolve(vaultUUID, itemName, sectionName, fieldName)
}

// findVault finds the vault that a ref's account ("" if it names none) and
// vault name refer to, as opcli does.
func (p *Phone) findVault(account, vaultName string, autoAccount bool) (*vault.Keychain, string, error) {
	uuid, err := p.accountUUID(account)
	if err != nil {
		return nil, "", err
	}
	k, err := p.keychain(uuid)
	if err != nil {
		return nil, "", err
	}
	auto := account == "" && autoAccount
	vaultUUID, err := k.FindVaultByName(vaultName, auto)
	if err == nil || !auto {
		return k, vaultUUID, err
	}

	// Not in the default account: look in the others, by display name only.
	type match struct {
		k         *vault.Keychain
		vaultUUID string
	}
	var matches []match
	for _, a := range p.Snapshot.Accounts {
		if a.UUID == uuid {
			continue
		}
		other, err2 := p.keychain(a.UUID)
		if err2 != nil {
			continue
		}
		if v, err2 := other.FindVaultByName(vaultName, true); err2 == nil {
			matches = append(matches, match{other, v})
		}
	}
	switch len(matches) {
	case 0:
		return nil, "", err
	case 1:
		return matches[0].k, matches[0].vaultUUID, nil
	default:
		return nil, "", fmt.Errorf("vault %q found in multiple accounts; specify account with op://account:%s/...", vaultName, vaultName)
	}
}

// accountUUID finds an account by UUID, shorthand, email or sign-in URL;
// "" is the default account.
func (p *Phone) accountUUID(identifier string) (string, error) {
	if len(p.Snapshot.Accounts) == 0 {
		return "", errors.New("snapshot has no accounts")
	}
	if identifier == "" {
		if p.DefaultAccount != "" {
			return p.DefaultAccount, nil
		}
		return p.Snapshot.Accounts[0].UUID, nil
	}
	host := func(url string) string {
		url = strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://")
		return strings.TrimSuffix(url, "/")
	}
	for _, a := range p.Snapshot.Accounts {
		if identifier == a.UUID || identifier == a.Shorthand ||
			strings.EqualFold(identifier, a.Email) ||
			host(identifier) == host(a.SignInURL) {
			return a.UUID, nil
		}
	}
	return "", fmt.Errorf("account not found: %s", identifier)
}

func (p *Phone) keychain(accountUUID string) (*vault.Keychain, error) {
	if k, ok := p.keychains[accountUUID]; ok {
		return k, nil
	}
	key, ok := p.Keys[accountUUID]
	if !ok {
		return nil, fmt.Errorf("this phone has no key for account %s", accountUUID)
	}
	var accountType string
	for _, a := range p.Snapshot.Accounts {
		if a.UUID == accountUUID {
			accountType = a.Type
		}
	}
	primary, err := p.Snapshot.PrimaryKeyset(accountUUID)
	if err != nil {
		return nil, err
	}
	k, err := vault.NewKeychain(p.Snapshot, accountUUID, accountType, primary, key)
	if err != nil {
		return nil, err
	}
	if p.keychains == nil {
		p.keychains = map[string]*vault.Keychain{}
	}
	p.keychains[accountUUID] = k
	return k, nil
}
