// Package vault reads 1Password's encrypted data: it finds vaults, items and
// fields by name and decrypts them, given an account's primary symmetric key.
// Where the encrypted data comes from is up to the caller, through a Source:
// opcli reads the 1Password app's SQLite database, and the phone that
// approves remote requests reads a snapshot of it.
//
// It does no I/O of its own and has no cgo, so that gomobile can build it.
package vault

// Source is where a Keychain gets the encrypted data of one or more accounts.
// Items in the trash are not returned.
type Source interface {
	// PrimaryKeyset returns the account's keyset that is encrypted by the
	// account password (encryptedBy "mp").
	PrimaryKeyset(accountUUID string) (*Keyset, error)
	Keyset(accountUUID, keysetUUID string) (*Keyset, error)
	Vaults(accountUUID string) ([]Vault, error)
	Vault(accountUUID, vaultUUID string) (*Vault, error)
	Items(accountUUID, vaultUUID string) ([]Item, error)
	Item(accountUUID, vaultUUID, itemUUID string) (*Item, error)
	// File returns the encrypted contents of a file that an item refers to,
	// by its document ID. If the file isn't here, the error wraps
	// fs.ErrNotExist.
	File(accountUUID, documentID string) ([]byte, error)
}
