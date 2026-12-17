package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"opcli/remote"
)

// remoteDir holds the keys and state of remote approval (see package remote).
func remoteDir() (string, error) {
	if d := os.Getenv("OPCLI_REMOTE_DIR"); d != "" {
		return d, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".opcli", "remote"), nil
}

// loadOrCreateKey reads the Ed25519 key in remoteDir()/name, making it if
// there is none yet.
//
// TODO: keep these in the keychain (or the exporter's in 1Password), not in
// files. For now a file is what the prototype needs.
func loadOrCreateKey(name string) (ed25519.PrivateKey, error) {
	dir, err := remoteDir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name)
	data, err := os.ReadFile(path)
	if err == nil {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s is not a key", path)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := fmt.Fprintln(f, base64.StdEncoding.EncodeToString(seed)); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), f.Close()
}

// readPublicKey reads an Ed25519 public key, as base64, from a file.
func readPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%s is not a public key", path)
	}
	return key, nil
}

func publicKeyString(key ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

const remoteUsage = `Usage: opcli remote <command>

  snapshot -o <file>   Export this Mac's 1Password data, still encrypted, as
                       a snapshot signed with this Mac's exporter key, for
                       the phone. Needs no approval: nothing is decrypted.
  exporter-key         Print the exporter key's public half, for the phone
                       to trust.
  serve --listen <addr> --phone-key <file> [--snapshot <file>]
                       Run the daemon that opcli asks in remote mode
                       (OPCLI_REMOTE=1), and that the phone answers. Listen
                       on a tailnet address only. The phone key file holds
                       the phone's public key, as base64. With --snapshot,
                       the phone can fetch that snapshot from the daemon.`

func cmdRemote(args []string) error {
	if len(args) == 0 {
		return errors.New(remoteUsage)
	}
	switch args[0] {
	case "snapshot":
		if len(args) != 3 || args[1] != "-o" {
			return errors.New(remoteUsage)
		}
		return cmdRemoteSnapshot(args[2])
	case "serve":
		return cmdRemoteServe(args[1:])
	case "exporter-key":
		key, err := loadOrCreateKey("exporter.key")
		if err != nil {
			return err
		}
		fmt.Println(publicKeyString(key))
		return nil
	default:
		return errors.New(remoteUsage)
	}
}

func cmdRemoteSnapshot(out string) error {
	key, err := loadOrCreateKey("exporter.key")
	if err != nil {
		return err
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()

	snap, err := exportSnapshot(db)
	if err != nil {
		return err
	}
	signed, err := snap.Sign(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, signed, 0600); err != nil {
		return err
	}
	var items int
	for _, a := range snap.Accounts {
		items += len(a.Items)
	}
	fmt.Fprintf(os.Stderr, "opcli: wrote %s: %d account(s), %d item(s), %d bytes, signed by %s\n",
		out, len(snap.Accounts), items, len(signed), publicKeyString(key))
	return nil
}

// exportSnapshot copies the encrypted data of every account in the 1Password
// app's database into a snapshot. It decrypts nothing.
func exportSnapshot(db *sql.DB) (*remote.Snapshot, error) {
	host, _ := os.Hostname()
	snap := &remote.Snapshot{Created: time.Now().UTC(), Exporter: host}

	accounts, err := getAccounts(db)
	if err != nil {
		return nil, err
	}
	for _, a := range accounts {
		acct := remote.SnapshotAccount{
			UUID:      a.AccountUUID,
			Type:      a.AccountType,
			Email:     a.Email,
			SignInURL: a.URL,
			Shorthand: ExtractShorthand(a.URL),
		}
		if acct.Keysets, err = getKeysets(db, a.AccountUUID); err != nil {
			return nil, err
		}
		if acct.Vaults, err = getVaults(db, a.AccountUUID); err != nil {
			return nil, err
		}
		for _, v := range acct.Vaults {
			items, err := getItems(db, a.AccountUUID, v.VaultUUID)
			if err != nil {
				return nil, err
			}
			acct.Items = append(acct.Items, items...)
		}
		snap.Accounts = append(snap.Accounts, acct)
	}
	return snap, nil
}
