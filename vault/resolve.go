package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
)

// ParseRef splits an op://[account:]vault/item/[section/]field URI. account
// and section are "" when it has none.
func ParseRef(uri string) (account, vault, item, section, field string, err error) {
	if !strings.HasPrefix(uri, "op://") {
		return "", "", "", "", "", fmt.Errorf("invalid URI: must start with op://")
	}
	path := uri[5:]

	// Extract optional account prefix (account:vault/...)
	colon := strings.Index(path, ":")
	slash := strings.Index(path, "/")
	if colon != -1 && (slash == -1 || colon < slash) {
		account = path[:colon]
		path = path[colon+1:]
	}

	parts := strings.Split(path, "/")
	switch len(parts) {
	case 3:
		return account, parts[0], parts[1], "", parts[2], nil
	case 4:
		return account, parts[0], parts[1], parts[2], parts[3], nil
	default:
		return "", "", "", "", "", fmt.Errorf("invalid URI: expected op://[account:]vault/item/[section/]field")
	}
}

// Resolve reads one field of an item in a vault: by title or UUID for the
// item, and by section ("" for any) and field name. As in `op`, the field
// name can instead name a file of the item, and then the value is the file's
// contents.
func (k *Keychain) Resolve(vaultUUID, itemName, sectionName, fieldName string) (string, error) {
	item, err := k.FindItemByName(vaultUUID, itemName)
	if err != nil {
		return "", err
	}
	decryptedItem, err := k.DecryptDetail(vaultUUID, &item.EncDetails)
	if err != nil {
		return "", err
	}

	var files []*File
	if decryptedItem.Document != nil && sectionName == "" {
		files = append(files, decryptedItem.Document)
	}
	for i := range decryptedItem.Sections {
		s := &decryptedItem.Sections[i]
		if sectionName != "" && !sectionMatches(s, sectionName) {
			continue
		}
		for _, f := range s.Fields {
			if f.K == "file" {
				var file File
				if err := json.Unmarshal(f.V, &file); err != nil {
					return "", fmt.Errorf("failed to parse file field %q: %w", f.T, err)
				}
				files = append(files, &file)
			}
		}
	}
	files = slices.DeleteFunc(files, func(f *File) bool { return f.FileName != fieldName })
	if len(files) == 0 {
		return FindField(decryptedItem, sectionName, fieldName)
	}
	if len(files) > 1 {
		return "", fmt.Errorf("item has %d files named %q", len(files), fieldName)
	}
	file := files[0]

	// The 1Password app keeps the files it has downloaded next to its
	// database, each encrypted (AES-GCM) with the key the item holds for it.
	// opcli doesn't talk to the server, so those are the ones it can read.
	if !regexp.MustCompile(`^[a-z0-9]+$`).MatchString(file.DocumentID) {
		return "", fmt.Errorf("file %q has a malformed document ID", fieldName)
	}
	ciphertext, err := k.src.File(k.accountUUID, file.DocumentID)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("file %q has not been downloaded to this Mac: open it in the 1Password app first", fieldName)
	} else if err != nil {
		return "", err
	}
	key, err := Base64URLDecode(file.EncryptionKey.K)
	if err != nil {
		return "", fmt.Errorf("failed to decode key of file %q: %w", fieldName, err)
	}
	nonce, err := Base64URLDecode(file.Nonce)
	if err != nil {
		return "", fmt.Errorf("failed to decode nonce of file %q: %w", fieldName, err)
	}
	contents, err := DecryptAESGCM(ciphertext, key, nonce)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt file %q: %w", fieldName, err)
	}
	return string(contents), nil
}

// VaultDisplayName returns the display name for a vault.
// The personal vault (type P) has special display names based on account type:
// - Individual (I): "Personal"
// - Family (F): "Private"
// - Teams/Business (T/B): "Employee"
func VaultDisplayName(vaultType, accountType, storedName string) string {
	if vaultType == "P" {
		switch accountType {
		case "I":
			return "Personal"
		case "F":
			return "Private"
		case "T", "B":
			return "Employee"
		}
	}
	return storedName
}

// fieldMatches checks if a field matches the given name (exact match).
func fieldMatches(f *Field, name string) bool {
	return f.FieldLabel() == name ||
		f.FieldID() == name ||
		f.Designation == name ||
		f.Name == name ||
		f.ID == name
}

// sectionMatches checks if a section matches the given name (exact match).
func sectionMatches(s *Section, name string) bool {
	return s.Name == name || s.Title == name
}

// FindField searches for a field in the decrypted item.
// If sectionName is specified, only searches that section.
// If sectionName is empty, searches everywhere but requires unambiguous match.
func FindField(item *DecryptedItem, sectionName, fieldName string) (string, error) {
	type match struct {
		value   string
		section string // empty for top-level
	}
	var matches []match

	// If section specified, only search that section
	if sectionName != "" {
		for i := range item.Sections {
			s := &item.Sections[i]
			if !sectionMatches(s, sectionName) {
				continue
			}
			for j := range s.Fields {
				f := &s.Fields[j]
				if fieldMatches(f, fieldName) {
					return f.FieldValue(), nil
				}
			}
			return "", fmt.Errorf("field %w in section %q: %s", ErrNotFound, sectionName, fieldName)
		}
		return "", fmt.Errorf("section not found: %s", sectionName)
	}

	// No section specified - search everywhere
	// Check top-level fields first
	for i := range item.Fields {
		f := &item.Fields[i]
		if fieldMatches(f, fieldName) {
			matches = append(matches, match{value: f.FieldValue(), section: ""})
		}
	}

	// Check sections
	for i := range item.Sections {
		s := &item.Sections[i]
		sectionLabel := s.Title
		if sectionLabel == "" {
			sectionLabel = s.Name
		}
		for j := range s.Fields {
			f := &s.Fields[j]
			if fieldMatches(f, fieldName) {
				matches = append(matches, match{value: f.FieldValue(), section: sectionLabel})
			}
		}
	}

	// Fallback to extras (top-level keys) only when there's no fields array.
	// This handles Password items created without a username field, where
	// 1Password stores the password as a top-level JSON key instead.
	if len(matches) == 0 && len(item.Fields) == 0 {
		if v, ok := item.Extras[fieldName]; ok {
			matches = append(matches, match{value: v, section: ""})
		}
	}

	if len(matches) == 0 {
		return "", fmt.Errorf("field %w: %s", ErrNotFound, fieldName)
	}

	if len(matches) == 1 {
		return matches[0].value, nil
	}

	// Multiple matches - check if they all have the same value
	allSame := true
	for _, m := range matches[1:] {
		if m.value != matches[0].value {
			allSame = false
			break
		}
	}
	if allSame {
		return matches[0].value, nil
	}

	// Ambiguous - list where the field was found
	var locations []string
	for _, m := range matches {
		if m.section == "" {
			locations = append(locations, "(top-level)")
		} else {
			locations = append(locations, fmt.Sprintf("section %q", m.section))
		}
	}
	return "", fmt.Errorf("field %q is ambiguous, found in: %s", fieldName, strings.Join(locations, ", "))
}

// AlwaysAllowedTitle is the title of an item that a vault can hold to let
// some of its own refs be read without approval: the item's notes list them,
// one per line. A ref can be in quotes, and can follow the name of the one
// command it is allowed for:
//
//	op://Robots/healthchecks/api key
//	ssh-sign "op://Jeremy/commit signing/private key"
//
// Only refs into the note's own vault count, so being able to write to one
// vault lets nobody open up another.
const AlwaysAllowedTitle = "opcli always-allowed refs"

// AlwaysAllowedNote returns the notes of the vault's always-allowed item, or
// "" if it has none.
func (k *Keychain) AlwaysAllowedNote(vaultUUID string) (string, error) {
	item, err := k.FindItemByName(vaultUUID, AlwaysAllowedTitle)
	if errors.Is(err, ErrNotFound) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	details, err := k.DecryptDetail(vaultUUID, &item.EncDetails)
	if err != nil {
		return "", err
	}
	return details.Extras["notesPlain"], nil
}

// NoteAllows reports whether an always-allowed note (see AlwaysAllowedTitle)
// lets command read the ref, which resolved to the note's vault. A line
// matches if it is the same ref, whatever account either names.
func NoteAllows(note, command, ref string) bool {
	_, vaultName, itemName, sectionName, fieldName, err := ParseRef(ref)
	if err != nil {
		return false
	}
	for line := range strings.Lines(note) {
		lineCommand, lineRef := command, strings.TrimSpace(line)
		if !strings.HasPrefix(lineRef, "op://") && !strings.HasPrefix(lineRef, `"`) {
			lineCommand, lineRef, _ = strings.Cut(lineRef, " ")
			lineRef = strings.TrimSpace(lineRef)
		}
		if len(lineRef) >= 2 && lineRef[0] == '"' && lineRef[len(lineRef)-1] == '"' {
			lineRef = lineRef[1 : len(lineRef)-1]
		}
		_, v, i, s, f, err := ParseRef(lineRef)
		if err == nil && lineCommand == command &&
			[4]string{v, i, s, f} == [4]string{vaultName, itemName, sectionName, fieldName} {
			return true
		}
	}
	return false
}
