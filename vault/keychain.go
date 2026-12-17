package vault

import (
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

// Keychain holds the decrypted keys of one account, and decrypts its vaults
// and items as they are asked for.
type Keychain struct {
	src             Source
	accountUUID     string                     // 1Password account UUID
	accountType     string                     // I=Individual, F=Family, T=Teams, B=Business
	primaryKeysetID string                     // UUID of the primary keyset
	keysetRSAKeys   map[string]*rsa.PrivateKey // keyset UUID -> RSA private key
	keysetSymKeys   map[string][]byte          // keyset UUID -> symmetric key
	keysetMu        sync.RWMutex               // protects keysetRSAKeys and keysetSymKeys
	vaultKeys       map[string][]byte          // vault UUID -> symmetric key
	vaultKeysMu     sync.RWMutex               // protects vaultKeys for concurrent access

	// Trace, if set, is told about each step that takes time.
	Trace func(step string)
}

// NewKeychain opens an account given its primary keyset and that keyset's
// symmetric key, which is what the account password (with the Secret Key)
// decrypts. Deriving that key is up to the caller: see DecryptPBES2.
func NewKeychain(src Source, accountUUID, accountType string, primary *Keyset, primarySymKey []byte) (*Keychain, error) {
	k := &Keychain{
		src:             src,
		accountUUID:     accountUUID,
		accountType:     accountType,
		primaryKeysetID: primary.KeysetUUID,
		keysetRSAKeys:   make(map[string]*rsa.PrivateKey),
		keysetSymKeys:   map[string][]byte{primary.KeysetUUID: primarySymKey},
		vaultKeys:       make(map[string][]byte),
	}

	decryptedPriKeyJSON, err := DecryptEncryptedData(&primary.EncPriKey, primarySymKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt private key: %w", err)
	}
	primaryRSA, err := ParseRSAPrivateKey(decryptedPriKeyJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to parse RSA private key: %w", err)
	}
	k.keysetRSAKeys[primary.KeysetUUID] = primaryRSA
	return k, nil
}

func (k *Keychain) trace(step string, args ...any) {
	if k.Trace != nil {
		k.Trace(fmt.Sprintf(step, args...))
	}
}

// AccountUUID is the account this keychain opens.
func (k *Keychain) AccountUUID() string { return k.accountUUID }

// AccountType is I (Individual), F (Family), T (Teams) or B (Business).
func (k *Keychain) AccountType() string { return k.accountType }

// Source is where the keychain reads its encrypted data.
func (k *Keychain) Source() Source { return k.src }

// keysetRSAKey returns the RSA private key for a keyset, decrypting it if needed
func (k *Keychain) keysetRSAKey(keysetUUID string) (*rsa.PrivateKey, error) {
	// Check cache with read lock
	k.keysetMu.RLock()
	if rsaKey, ok := k.keysetRSAKeys[keysetUUID]; ok {
		k.keysetMu.RUnlock()
		return rsaKey, nil
	}
	// Get parent RSA key while holding read lock (primary is always available)
	parentRSA := k.keysetRSAKeys[k.primaryKeysetID]
	k.keysetMu.RUnlock()

	keyset, err := k.src.Keyset(k.accountUUID, keysetUUID)
	if err != nil {
		return nil, fmt.Errorf("failed to get keyset %s: %w", keysetUUID, err)
	}

	// Non-primary keysets need their parent's RSA key
	if keyset.EncryptedBy != k.primaryKeysetID {
		k.keysetMu.RLock()
		var ok bool
		parentRSA, ok = k.keysetRSAKeys[keyset.EncryptedBy]
		k.keysetMu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("cannot decrypt keyset %s: parent keyset %s unavailable",
				keysetUUID, keyset.EncryptedBy)
		}
	}

	symKeyData, err := Base64URLDecode(keyset.EncSymKey.Data)
	if err != nil {
		return nil, fmt.Errorf("failed to decode keyset sym key: %w", err)
	}
	decryptedSymKeyJSON, err := RSADecryptOAEP(parentRSA, symKeyData)
	if err != nil {
		return nil, fmt.Errorf("failed to RSA decrypt keyset sym key: %w", err)
	}
	symKey, err := ExtractSymmetricKey(decryptedSymKeyJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to extract keyset sym key: %w", err)
	}

	decryptedPriKeyJSON, err := DecryptEncryptedData(&keyset.EncPriKey, symKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt keyset private key: %w", err)
	}
	rsaKey, err := ParseRSAPrivateKey(decryptedPriKeyJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to parse keyset RSA key: %w", err)
	}

	k.keysetMu.Lock()
	k.keysetSymKeys[keysetUUID] = symKey
	k.keysetRSAKeys[keysetUUID] = rsaKey
	k.keysetMu.Unlock()

	return rsaKey, nil
}

// VaultKey retrieves or decrypts the vault key for the given vault UUID
func (k *Keychain) VaultKey(vaultUUID string) ([]byte, error) {
	k.vaultKeysMu.RLock()
	if key, ok := k.vaultKeys[vaultUUID]; ok {
		k.vaultKeysMu.RUnlock()
		return key, nil
	}
	k.vaultKeysMu.RUnlock()

	vault, err := k.src.Vault(k.accountUUID, vaultUUID)
	if err != nil {
		return nil, err
	}

	// Get the RSA key for the keyset that encrypted this vault key
	rsaKey, err := k.keysetRSAKey(vault.EncVaultKey.Kid)
	if err != nil {
		return nil, fmt.Errorf("failed to get keyset RSA key: %w", err)
	}

	keyData, err := Base64URLDecode(vault.EncVaultKey.Data)
	if err != nil {
		return nil, fmt.Errorf("failed to decode vault key data: %w", err)
	}
	decryptedKeyJSON, err := RSADecryptOAEP(rsaKey, keyData)
	if err != nil {
		return nil, fmt.Errorf("failed to RSA decrypt vault key: %w", err)
	}
	key, err := ExtractSymmetricKey(decryptedKeyJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to extract vault symmetric key: %w", err)
	}

	k.vaultKeysMu.Lock()
	k.vaultKeys[vaultUUID] = key
	k.vaultKeysMu.Unlock()

	return key, nil
}

// DecryptDetailsJSON decrypts an item's details, as 1Password's own JSON.
func (k *Keychain) DecryptDetailsJSON(vaultUUID string, encDetails *EncryptedData) ([]byte, error) {
	key, err := k.VaultKey(vaultUUID)
	if err != nil {
		return nil, err
	}
	decrypted, err := DecryptEncryptedData(encDetails, key)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt details: %w", err)
	}
	return decrypted, nil
}

// DecryptOverview decrypts an item overview using the vault key
func (k *Keychain) DecryptOverview(vaultUUID string, encOverview *EncryptedData) (*DecryptedOverview, error) {
	key, err := k.VaultKey(vaultUUID)
	if err != nil {
		return nil, err
	}
	decrypted, err := DecryptEncryptedData(encOverview, key)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt overview: %w", err)
	}
	var overview DecryptedOverview
	if err := json.Unmarshal(decrypted, &overview); err != nil {
		return nil, fmt.Errorf("failed to parse decrypted overview: %w", err)
	}
	return &overview, nil
}

// DecryptDetail decrypts item details using the vault key
func (k *Keychain) DecryptDetail(vaultUUID string, encDetails *EncryptedData) (*DecryptedItem, error) {
	decrypted, err := k.DecryptDetailsJSON(vaultUUID, encDetails)
	if err != nil {
		return nil, err
	}
	var item DecryptedItem
	if err := json.Unmarshal(decrypted, &item); err != nil {
		return nil, fmt.Errorf("failed to parse decrypted details: %w", err)
	}
	return &item, nil
}

// DecryptVaultName decrypts the vault attributes and returns the display name and raw name.
func (k *Keychain) DecryptVaultName(v *Vault) (displayName, rawName string, err error) {
	key, err := k.VaultKey(v.VaultUUID)
	if err != nil {
		return "", "", err
	}
	attrsJSON, err := DecryptEncryptedData(&v.EncAttrs, key)
	if err != nil {
		return "", "", fmt.Errorf("failed to decrypt vault attrs: %w", err)
	}
	var attrs struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(attrsJSON, &attrs); err != nil {
		return "", "", fmt.Errorf("failed to parse decrypted attrs: %w", err)
	}
	return VaultDisplayName(v.VaultType, k.accountType, attrs.Name), attrs.Name, nil
}

// ErrNotFound is what FindVaultByName, FindItemByName and FindField fail with
// (wrapped) when nothing has that name.
var ErrNotFound = errors.New("not found")

// FindVaultByName finds a vault by name or UUID. With displayOnly, only the
// name 1Password shows counts, not the one stored for the personal vault.
func (k *Keychain) FindVaultByName(vaultName string, displayOnly bool) (string, error) {
	vaults, err := k.src.Vaults(k.accountUUID)
	if err != nil {
		return "", err
	}
	k.trace("    getVaults (%d vaults)", len(vaults))

	// Check for UUID match first (no decryption needed)
	for _, v := range vaults {
		if v.VaultUUID == vaultName {
			k.trace("    matched by UUID")
			return v.VaultUUID, nil
		}
	}

	// Decrypt all vault names in parallel
	type vaultResult struct {
		uuid        string
		displayName string
		rawName     string
	}
	decrypted := make([]vaultResult, len(vaults))
	var wg sync.WaitGroup
	for i := range vaults {
		wg.Go(func() {
			displayName, rawName, err := k.DecryptVaultName(&vaults[i])
			if err == nil {
				decrypted[i] = vaultResult{vaults[i].VaultUUID, displayName, rawName}
			}
		})
	}
	wg.Wait()
	k.trace("    decrypt %d vault names (parallel)", len(vaults))

	for _, r := range decrypted {
		if r.uuid != "" && (r.displayName == vaultName || !displayOnly && r.rawName == vaultName) {
			return r.uuid, nil
		}
	}

	return "", fmt.Errorf("vault %w: %s", ErrNotFound, vaultName)
}

// FindItemByName finds an item in a vault by title or UUID.
func (k *Keychain) FindItemByName(vaultUUID, itemName string) (*Item, error) {
	items, err := k.src.Items(k.accountUUID, vaultUUID)
	if err != nil {
		return nil, err
	}
	k.trace("    getItems (%d items)", len(items))

	for i := range items {
		overview, err := k.DecryptOverview(vaultUUID, &items[i].EncOverview)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt overview of item %s: %w", items[i].UUID, err)
		}
		if overview.Title == itemName || items[i].UUID == itemName {
			k.trace("    decrypt %d item overviews", i+1)
			return &items[i], nil
		}
	}

	return nil, fmt.Errorf("item %w: %s", ErrNotFound, itemName)
}
