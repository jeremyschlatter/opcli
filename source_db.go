package main

import (
	"database/sql"
	"os"
	"path/filepath"

	"opcli/vault"
)

// The 1Password data types, which live in package vault with the code that
// decrypts them.
type (
	EncryptedData     = vault.EncryptedData
	Account           = vault.Account
	Keyset            = vault.Keyset
	Vault             = vault.Vault
	Item              = vault.Item
	DecryptedOverview = vault.DecryptedOverview
	DecryptedItem     = vault.DecryptedItem
	File              = vault.File
	Field             = vault.Field
	Section           = vault.Section
	JWK               = vault.JWK
)

// dbSource is the 1Password app's database, as a vault.Source.
type dbSource struct{ db *sql.DB }

var _ vault.Source = dbSource{}

func (s dbSource) PrimaryKeyset(account string) (*Keyset, error) {
	return getPrimaryKeyset(s.db, account)
}

func (s dbSource) Keyset(account, keyset string) (*Keyset, error) {
	return getKeyset(s.db, account, keyset)
}

func (s dbSource) Vaults(account string) ([]Vault, error) { return getVaults(s.db, account) }

func (s dbSource) Vault(account, vault string) (*Vault, error) {
	return getVaultByUUID(s.db, account, vault)
}

func (s dbSource) Items(account, vault string) ([]Item, error) {
	return getItems(s.db, account, vault)
}

func (s dbSource) Item(account, vault, item string) (*Item, error) {
	return getItem(s.db, account, vault, item)
}

// File reads a file that the 1Password app has downloaded: it keeps them
// next to its database, each encrypted with the key the item holds for it.
func (s dbSource) File(account, documentID string) ([]byte, error) {
	dbPath, err := getDBPath()
	if err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(filepath.Dir(dbPath), "files", account, documentID))
}
