package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"opcli/migrations"
	"opcli/vault"
)

// AppKit requires GUI work to happen on pthread_main_np() — the process's
// initial OS thread. Go's main goroutine starts on that thread but the
// scheduler is free to migrate it at any blocking point. Locking the main
// goroutine to its starting thread keeps our cgo call into AppKit (from
// authenticateTouchID) on the right thread; without this lock we see
// intermittent SIGTRAPs inside `[NSApp run]` when the goroutine happens to
// have migrated to a non-main thread by the time we call into Cocoa.
func init() { runtime.LockOSThread() }

// Timing instrumentation (enabled via OPCLI_TIMING=1)
var timingEnabled = os.Getenv("OPCLI_TIMING") != ""

type timer struct {
	start  time.Time
	last   time.Time
	events []timerEvent
}

type timerEvent struct {
	name      string
	elapsed   time.Duration
	sinceLast time.Duration
}

func newTimer() *timer {
	now := time.Now()
	return &timer{start: now, last: now}
}

func (t *timer) mark(name string) {
	if !timingEnabled {
		return
	}
	now := time.Now()
	t.events = append(t.events, timerEvent{
		name:      name,
		elapsed:   now.Sub(t.start),
		sinceLast: now.Sub(t.last),
	})
	t.last = now
}

func (t *timer) print() {
	if !timingEnabled || len(t.events) == 0 {
		return
	}
	fmt.Fprintln(os.Stderr, "\n[Timing breakdown]")
	for _, e := range t.events {
		fmt.Fprintf(os.Stderr, "  %6.1fms (+%5.1fms)  %s\n",
			float64(e.elapsed.Microseconds())/1000,
			float64(e.sinceLast.Microseconds())/1000,
			e.name)
	}
	fmt.Fprintf(os.Stderr, "  %6.1fms total\n", float64(t.events[len(t.events)-1].elapsed.Microseconds())/1000)
}

// testCommands is populated by test_helpers.go in test builds
var testCommands map[string]func() error

// Version is set at build time via -ldflags
var Version = "dev"

// exitAuthRefused is the exit status when Touch ID didn't authenticate
// (ErrAuthRefused). Every other error exits 1.
const exitAuthRefused = 3

// fatal prints err and exits. If the DB was migrated in memory from a
// pre-v60 schema, it says so: those migrations are best-effort and may be the cause.
func fatal(err error) {
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	if migratedFromVersion != 0 {
		fmt.Fprintf(os.Stderr, "Note: this 1Password database is at schema v%d and was migrated to v%d in memory. Support for old schemas is best-effort, so this error may come from an incomplete migration.\n", migratedFromVersion, len(migrations.All)-1)
	}
	if errors.Is(err, ErrAuthRefused) {
		os.Exit(exitAuthRefused)
	}
	os.Exit(1)
}

func main() {
	// Shim mode: run through a symlink named for another executable (eg
	// ~/.opcli/shims/fly -> opcli), we are that executable's shell plugin.
	// Unlike a shell alias, a shim on the PATH also works for scripts and agents.
	if name := filepath.Base(os.Args[0]); !strings.HasPrefix(name, "opcli") {
		code, err := cmdPlugin(append([]string{"run", "--", name}, os.Args[1:]...), "")
		if err != nil {
			fatal(err)
		}
		os.Exit(code)
	}

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	// Parse --account flag (can appear anywhere before a "--": what follows
	// that is someone else's command line)
	var accountFlag string
	args := make([]string, 0, len(os.Args))
	for i := 0; i < len(os.Args); i++ {
		arg := os.Args[i]
		if arg == "--" {
			args = append(args, os.Args[i:]...)
			break
		}
		if arg == "--account" && i+1 < len(os.Args) {
			accountFlag = os.Args[i+1]
			i++ // skip next arg
		} else if strings.HasPrefix(arg, "--account=") {
			accountFlag = strings.TrimPrefix(arg, "--account=")
		} else {
			args = append(args, arg)
		}
	}

	if len(args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := args[1]

	// Check for test commands (only available in test builds)
	if testCommands != nil {
		if fn, ok := testCommands[cmd]; ok {
			if err := fn(); err != nil {
				fatal(err)
			}
			return
		}
	}

	switch cmd {
	case "account":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "Usage: opcli account <list|forget>")
			os.Exit(1)
		}
		switch args[2] {
		case "list":
			if err := cmdAccountList(); err != nil {
				fatal(err)
			}
		case "forget":
			acct := accountFlag
			if acct == "" && len(args) > 3 {
				acct = args[3]
			}
			if err := cmdAccountForget(acct); err != nil {
				fatal(err)
			}
		default:
			fmt.Fprintf(os.Stderr, "Unknown account subcommand: %s\n", args[2])
			os.Exit(1)
		}
	case "read":
		if err := cmdRead(args[2:], accountFlag); err != nil {
			fatal(err)
		}
	case "list":
		if err := cmdList(accountFlag); err != nil {
			fatal(err)
		}
	case "get":
		var uri string
		var reveal bool
		for _, arg := range args[2:] {
			if arg == "--reveal" {
				reveal = true
			} else if uri == "" && !strings.HasPrefix(arg, "-") {
				uri = arg
			} else {
				uri = ""
				break
			}
		}
		if uri == "" {
			fmt.Fprintln(os.Stderr, "Usage: opcli get [--reveal] <op://vault/item>")
			os.Exit(1)
		}
		if err := cmdGet(uri, reveal, accountFlag); err != nil {
			fatal(err)
		}
	case "ssh-sign":
		if err := cmdSSHSign(args[2:], accountFlag); err != nil {
			fatal(err)
		}
	case "signin":
		if err := cmdSignin(accountFlag); err != nil {
			fatal(err)
		}
	case "signout":
		if err := cmdSignout(accountFlag); err != nil {
			fatal(err)
		}
	case "inject":
		if err := cmdInject(args[2:], accountFlag); err != nil {
			fatal(err)
		}
	case "run":
		code, err := cmdRun(args[2:], accountFlag)
		if err != nil {
			fatal(err)
		}
		os.Exit(code)
	case "plugin":
		code, err := cmdPlugin(args[2:], accountFlag)
		if err != nil {
			fatal(err)
		}
		os.Exit(code)
	case "remote":
		if err := cmdRemote(args[2:]); err != nil {
			fatal(err)
		}
	case "versioned-backup-poll":
		if err := cmdVersionedBackupPoll(); err != nil {
			fatal(err)
		}
	case "version", "--version", "-v":
		fmt.Printf("opcli %s\n", Version)
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("opcli - Fast 1Password CLI")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  opcli signin [--account <acct>]      - Store credentials in Keychain")
	fmt.Println("  opcli signout [--account <acct>]     - Remove credentials from Keychain")
	fmt.Println("  opcli read <op://vault/item/field>   - Read a field from an item, or a file by its name")
	fmt.Println("  opcli read <op://vault/item/section/field>")
	fmt.Println("             [-n]                      - No newline after the value")
	fmt.Println("             [-o <file> [-f] [--file-mode <mode>]]")
	fmt.Println("                                       - Write the value to a file (-f to overwrite one)")
	fmt.Println("  opcli list [--account <acct>]        - List all vaults")
	fmt.Println("  opcli get [--reveal] <op://vault/item>")
	fmt.Println("                                       - Dump item as JSON; passwords and other")
	fmt.Println("                                         concealed values only with --reveal")
	fmt.Println("  opcli inject [-i file] [-o file]     - Inject secrets into template")
	fmt.Println("  opcli run [--env-file=<file>]... [--tui] -- <command>")
	fmt.Println("                                       - Run command with secrets as env vars")
	fmt.Println("  opcli plugin <list|init|inspect|clear|run>")
	fmt.Println("                                       - Authenticate other CLIs with shell plugins")
	fmt.Println("  opcli ssh-sign <op://vault/item/field> -Y sign -n <namespace> -f <pubkey file> <file>")
	fmt.Println("                                       - Sign <file> with an SSH key (ssh-keygen -Y sign compatible)")
	fmt.Println("  opcli account list                   - List all accounts")
	fmt.Println("  opcli account forget [<acct>]        - Remove an account")
	fmt.Println()
	fmt.Println("Account Selection:")
	fmt.Println("  --account <shorthand|email|uuid>     - Select account (default: most recent)")
	fmt.Println("  OP_ACCOUNT env var                   - Alternative to --account flag")
	fmt.Println()
	fmt.Println("Sessions:")
	fmt.Println("  Touch ID approves the specific secrets a command reads, for the coding")
	fmt.Println("  agent session or terminal tab it runs in. An approval lasts until its")
	fmt.Println("  secret goes 10 minutes unread, max 12 hours total.")
}

// resolveAccountUUID resolves an account identifier to a UUID.
// If accountFlag is empty, uses OP_ACCOUNT env var or default account.
func resolveAccountUUID(accountFlag string) (string, error) {
	// Check --account flag
	if accountFlag != "" {
		_, uuid, err := ResolveAccount(accountFlag)
		return uuid, err
	}

	// Check OP_ACCOUNT env var
	if envAcct := os.Getenv("OP_ACCOUNT"); envAcct != "" {
		_, uuid, err := ResolveAccount(envAcct)
		return uuid, err
	}

	// Use default account from keychain
	return GetDefaultAccount()
}

// selectDBAccount finds an account in the database matching the given criteria.
// If accountFlag is empty, returns the first account that has stored credentials.
func selectDBAccount(db *sql.DB, accountFlag string) (*AccountInfo, error) {
	accounts, err := getAccounts(db)
	if err != nil {
		return nil, err
	}

	if len(accounts) == 0 {
		return nil, fmt.Errorf("no accounts found in 1Password database")
	}

	// If no account specified, try to find one with stored credentials
	if accountFlag == "" {
		// First try the default account
		if defaultUUID, err := GetDefaultAccount(); err == nil {
			for i := range accounts {
				if accounts[i].AccountUUID == defaultUUID {
					return &accounts[i], nil
				}
			}
		}
		// Otherwise return first account
		return &accounts[0], nil
	}

	// Match by UUID, email, or URL
	for i := range accounts {
		a := &accounts[i]
		if a.AccountUUID == accountFlag ||
			a.Email == accountFlag ||
			strings.Contains(a.URL, accountFlag) {
			return a, nil
		}
		// Also check shorthand from stored credentials
		if stored, _, err := ResolveAccount(accountFlag); err == nil {
			if stored.Email == a.Email {
				return a, nil
			}
		}
	}

	return nil, fmt.Errorf("account not found: %s", accountFlag)
}

func cmdVersionedBackupPoll() error {
	os.Setenv(autoBackupDB, required)
	db, err := openDB()
	if err == nil {
		db.Close()
	}
	return err
}

func cmdAccountList() error {
	// List accounts from database
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()

	dbAccounts, err := getAccounts(db)
	if err != nil {
		return err
	}

	// Get stored credentials
	store, err := GetStoredAccounts()
	if err != nil {
		return err
	}

	fmt.Println("Accounts in 1Password database:")
	for _, a := range dbAccounts {
		shorthand := ExtractShorthand(a.URL)
		status := "(not signed in)"
		if stored, ok := store.Accounts[a.AccountUUID]; ok {
			status = "(signed in)"
			if stored.Shorthand != "" {
				shorthand = stored.Shorthand
			}
		}
		if store.Default == a.AccountUUID {
			status = "(signed in, default)"
		}
		fmt.Printf("  %s: %s %s\n", shorthand, a.Email, status)
	}

	return nil
}

func cmdAccountForget(accountFlag string) error {
	if accountFlag == "" {
		return fmt.Errorf("specify an account to forget")
	}

	_, uuid, err := ResolveAccount(accountFlag)
	if err != nil {
		return err
	}

	store, err := GetStoredAccounts()
	if err != nil {
		return err
	}

	acct, ok := store.Accounts[uuid]
	if !ok {
		return fmt.Errorf("account not found: %s", accountFlag)
	}

	if err := DeleteCredentials(uuid); err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Forgot account: %s (%s)\n", acct.Shorthand, acct.Email)
	return nil
}

func cmdSignin(accountFlag string) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()

	// Find account in database
	dbAccount, err := selectDBAccount(db, accountFlag)
	if err != nil {
		return err
	}

	// Get full account data
	account, err := getAccount(db, dbAccount.AccountUUID)
	if err != nil {
		return err
	}

	shorthand := ExtractShorthand(account.SignInURL)
	fmt.Fprintf(os.Stderr, "Signing in to: %s (%s)\n", account.UserEmail, shorthand)

	// Get secret key from database
	secretKey, err := getSecretKeyFromDB(db, dbAccount.AccountUUID)
	if err != nil {
		return fmt.Errorf("failed to read secret key from database: %w", err)
	}

	// Get account password
	fmt.Fprint(os.Stderr, "Enter account password: ")
	pwBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	if err != nil {
		return fmt.Errorf("failed to read password: %w", err)
	}
	fmt.Fprintln(os.Stderr)
	password := string(pwBytes)

	// Verify credentials work before storing
	fmt.Fprintln(os.Stderr, "Verifying credentials...")
	vk, err := newAccountKeychain(db, password, secretKey, account.UserEmail, dbAccount.AccountUUID, dbAccount.AccountType, nil)
	if err != nil {
		return fmt.Errorf("invalid credentials: %w", err)
	}
	_ = vk // only used to verify credentials; db closed by defer

	// Store in keychain
	if err := StoreCredentials(dbAccount.AccountUUID, password, shorthand, account.UserEmail, account.SignInURL); err != nil {
		return fmt.Errorf("failed to store credentials: %w", err)
	}

	fmt.Fprintln(os.Stderr, "Credentials stored in Keychain.")
	fmt.Fprintln(os.Stderr, "Touch ID will ask you to approve each secret a terminal or agent reads.")
	return nil
}

func cmdSignout(accountFlag string) error {
	accountUUID, err := resolveAccountUUID(accountFlag)
	if err != nil {
		return err
	}

	store, err := GetStoredAccounts()
	if err != nil {
		return err
	}

	acct, ok := store.Accounts[accountUUID]
	if !ok {
		return fmt.Errorf("account not found")
	}

	if err := DeleteCredentials(accountUUID); err != nil {
		return fmt.Errorf("failed to delete credentials: %w", err)
	}

	fmt.Fprintf(os.Stderr, "Signed out of %s\n", acct.Email)
	return nil
}

// AccountKeychains manages lazily-opened account keychains sharing a single DB connection.
type AccountKeychains struct {
	getDB          func() (*sql.DB, error)     // lazy DB open (started in background by openKeychains)
	defaultAccount string                      // UUID of the default/flag-specified account
	accounts       map[string]*AccountKeychain // keyed by account UUID
	store          *CredentialStore
	authorized     bool // Touch ID covers what this command reads: see authorize

	// In remote mode (see remote_client.go), the daemon gets the values, and
	// these are what it sent: by ref.
	remote                     bool
	remoteValues, remoteErrors map[string]string
}

// authorize makes sure the user has approved, with Touch ID, each thing the
// command is about to read. Nothing can be read before it: get refuses.
func (aks *AccountKeychains) authorize(grants ...Grant) error {
	if aks.remote {
		return errRemoteUnsupported
	}
	if err := Authorize(grants); err != nil {
		return err
	}
	aks.authorized = true
	return nil
}

// authorizeRefs is authorize for op:// URIs that will go to resolveRef, on
// behalf of the named command. The ones that their vault always allows need
// no approval: see vault.AlwaysAllowedTitle.
func (aks *AccountKeychains) authorizeRefs(command string, uris ...string) error {
	if aks.remote {
		return aks.authorizeRemote(command, uris)
	}
	var needApproval []string
	{
		aks.authorized = true        // to read the notes, and nothing else
		notes := map[string]string{} // by vault UUID
		for _, uri := range uris {
			account, vaultName, _, _, _, err := parseRef(uri)
			if err != nil {
				return err
			}
			ak, vaultUUID, err := aks.findVault(account, vaultName, nil)
			if errors.Is(err, errNotFound) {
				// Which vaults exist is not for saying before Touch ID:
				// resolveRef will fail the same way after it.
				needApproval = append(needApproval, uri)
				continue
			} else if err != nil {
				return err
			}
			note, ok := notes[vaultUUID]
			if !ok {
				if note, err = ak.AlwaysAllowedNote(vaultUUID); err != nil {
					return err
				}
				notes[vaultUUID] = note
			}
			if !vault.NoteAllows(note, command, uri) {
				needApproval = append(needApproval, uri)
			}
		}
		aks.authorized = false
	}

	// What a URI resolves to depends on these, so an approval is tied to them.
	context := aks.defaultAccount
	if os.Getenv("OPCLI_AUTO_ACCOUNT") != "" {
		context += "+auto"
	}
	var grants []Grant
	for _, uri := range needApproval {
		grants = append(grants, Grant{Key: "ref:" + context + ":" + uri, Ref: uri})
	}
	return aks.authorize(grants...)
}

// authorizeEverything asks for Touch ID to read every item of the given
// accounts (UUIDs). It asks every time: nothing stays approved afterwards.
func (aks *AccountKeychains) authorizeEverything(accounts []string) error {
	var names []string
	for _, uuid := range accounts {
		names = append(names, aks.store.Accounts[uuid].Shorthand)
	}
	if err := AuthenticateBiometricEverything(names); err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}
	aks.authorized = true
	return nil
}

func openKeychains(accountFlag string, t *timer) (*AccountKeychains, error) {
	if remoteMode() {
		if accountFlag != "" || os.Getenv("OP_ACCOUNT") != "" {
			return nil, errors.New("--account and OP_ACCOUNT are not available in remote mode yet: name the account in the ref, op://account:vault/...")
		}
		return &AccountKeychains{remote: true}, nil
	}
	// Start DB open in background
	dbCh := make(chan struct {
		*sql.DB
		error
	}, 1)
	go func() {
		db, err := openDB()
		dbCh <- struct {
			*sql.DB
			error
		}{db, err}
	}()

	// Meanwhile, do keychain operations (pays keychain cold-start cost in parallel with DB)
	accountUUID, err := resolveAccountUUID(accountFlag)
	if err != nil {
		return nil, err
	}
	if t != nil {
		t.mark("resolve account")
	}

	store, err := GetStoredAccounts()
	if err != nil {
		return nil, err
	}
	if _, ok := store.Accounts[accountUUID]; !ok {
		return nil, fmt.Errorf("account not found in stored credentials (run 'opcli signin' first)")
	}
	if t != nil {
		t.mark("get stored accounts")
	}

	return &AccountKeychains{
		getDB: sync.OnceValues(func() (*sql.DB, error) {
			res := <-dbCh
			if t != nil {
				t.mark("open DB (parallel)")
			}
			return res.DB, res.error
		}),
		defaultAccount: accountUUID,
		accounts:       make(map[string]*AccountKeychain),
		store:          store,
	}, nil
}

// get returns the AccountKeychain for the given identifier (shorthand, UUID, email, or URL).
// Pass "" to get the default account. Lazily opens accounts on first access.
func (aks *AccountKeychains) get(identifier string, t *timer) (*AccountKeychain, error) {
	uuid := aks.defaultAccount
	if identifier != "" && identifier != uuid {
		// Resolve identifier to UUID
		_, resolved, err := resolveAccountFromStore(aks.store, identifier)
		if err != nil {
			return nil, err
		}
		uuid = resolved
	}

	if ak, ok := aks.accounts[uuid]; ok {
		return ak, nil
	}

	storedAcct, ok := aks.store.Accounts[uuid]
	if !ok {
		return nil, fmt.Errorf("account not found in stored credentials (run 'opcli signin' first)")
	}

	if !aks.authorized {
		panic("AccountKeychains.get before authorize")
	}
	password, err := GetPassword(uuid)
	if err != nil {
		return nil, err
	}

	db, err := aks.getDB()
	if err != nil {
		return nil, err
	}

	accounts, err := getAccounts(db)
	if err != nil {
		return nil, err
	}
	if t != nil {
		t.mark("get accounts")
	}

	var accountType string
	for _, a := range accounts {
		if a.AccountUUID == uuid {
			accountType = a.AccountType
			break
		}
	}

	secretKey, err := getSecretKeyFromDB(db, uuid)
	if err != nil {
		return nil, fmt.Errorf("failed to read secret key from database: %w", err)
	}
	if t != nil {
		t.mark("read secret key (DB)")
	}

	ak, err := newAccountKeychain(db, password, secretKey, storedAcct.Email, uuid, accountType, t)
	if err != nil {
		return nil, err
	}
	if t != nil {
		t.mark("init keychain (key derivation)")
	}

	aks.accounts[uuid] = ak
	return ak, nil
}

func (aks *AccountKeychains) Close() {
	if aks.remote {
		return
	}
	if db, err := aks.getDB(); err == nil {
		db.Close()
	}
}

// AccountKeychain holds decrypted keys for accessing a single account's vault items.
type AccountKeychain = vault.Keychain

// newAccountKeychain opens an account in the 1Password app's database. The
// account password and Secret Key decrypt the primary keyset's symmetric
// key, which is cached in the keychain: deriving it is slow.
func newAccountKeychain(db *sql.DB, password, secretKey, email, accountUUID, accountType string, t *timer) (*AccountKeychain, error) {
	mark := func(step string) {
		if t != nil {
			t.mark(step)
		}
	}
	src := dbSource{db}

	keyset, err := src.PrimaryKeyset(accountUUID)
	if err != nil {
		return nil, fmt.Errorf("failed to get primary keyset: %w", err)
	}
	mark("  get primary keyset (DB)")

	// Try to use cached symmetric key (avoids expensive PBKDF2)
	// Cache key includes salt so it invalidates if credentials change
	cacheKey := keyset.KeysetUUID + "-" + keyset.EncSymKey.P2s
	symKey, err := GetCachedSymKey(accountUUID, cacheKey)
	if err == nil {
		mark("  symmetric key (cached)")
	} else {
		// Decrypt the symmetric key using 2SKD (PBKDF2 - expensive!)
		decryptedSymKeyJSON, err := vault.DecryptPBES2(&keyset.EncSymKey, secretKey, password, email)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt symmetric key: %w", err)
		}
		mark("  PBKDF2 key derivation")

		symKey, err = vault.ExtractSymmetricKey(decryptedSymKeyJSON)
		if err != nil {
			return nil, fmt.Errorf("failed to extract symmetric key: %w", err)
		}

		// Cache for next time (ignore errors - caching is best-effort)
		SetCachedSymKey(accountUUID, cacheKey, symKey)
	}

	ak, err := vault.NewKeychain(src, accountUUID, accountType, keyset, symKey)
	if err != nil {
		return nil, err
	}
	mark("  decrypt RSA key")
	if t != nil {
		ak.Trace = t.mark
	}
	return ak, nil
}

// errNotFound is what lookups by name fail with (wrapped) when nothing has
// that name.
var errNotFound = vault.ErrNotFound

// cmdRead takes the flags that `op read` does.
func cmdRead(args []string, accountFlag string) error {
	var uri, outFile string
	var noNewline, force bool
	fileMode := fs.FileMode(0600)
	for i := 0; i < len(args); i++ {
		// A flag's value can follow it or be joined to it with "=".
		arg, value, joined := strings.Cut(args[i], "=")
		flagValue := func() (string, error) {
			if joined {
				return value, nil
			}
			if i++; i == len(args) {
				return "", fmt.Errorf("%s requires an argument", arg)
			}
			return args[i], nil
		}
		var err error
		switch {
		case arg == "-n" || arg == "--no-newline":
			noNewline = true
		case arg == "-f" || arg == "--force":
			force = true
		case arg == "-o" || arg == "--out-file":
			outFile, err = flagValue()
		case arg == "--file-mode":
			var mode string
			var parsed uint64
			if mode, err = flagValue(); err == nil {
				parsed, err = strconv.ParseUint(mode, 8, 32)
				fileMode = fs.FileMode(parsed)
			}
		case uri == "" && !strings.HasPrefix(arg, "-"):
			uri = args[i]
		default:
			return fmt.Errorf("unexpected argument: %s", args[i])
		}
		if err != nil {
			return err
		}
	}
	if uri == "" {
		return errors.New("usage: opcli read [-n] [-o <file> [-f] [--file-mode <mode>]] <op://vault/item/field>")
	}
	// op asks before it overwrites a file. opcli asks nothing, so refuses.
	if outFile != "" && !force {
		if _, err := os.Lstat(outFile); err == nil {
			return fmt.Errorf("%s exists: use --force to overwrite it", outFile)
		}
	}

	t := newTimer()

	aks, err := openKeychains(accountFlag, t)
	if err != nil {
		return err
	}
	defer aks.Close()

	if err := aks.authorizeRefs("read", uri); err != nil {
		return err
	}
	t.mark("authorize (session check)")

	value, err := resolveRef(aks, uri, t)
	if err != nil {
		return err
	}

	// Like op: a file gets exactly the value, and is named on stdout.
	switch {
	case outFile != "":
		if err := os.WriteFile(outFile, []byte(value), fileMode); err != nil {
			return err
		}
		if err := os.Chmod(outFile, fileMode); err != nil { // WriteFile leaves the mode of a file that was there
			return err
		}
		fmt.Println(outFile)
	case noNewline:
		fmt.Print(value)
	default:
		fmt.Println(value)
	}
	t.print()
	return nil
}

// parseRef splits an op://[account:]vault/item/[section/]field URI. account
// and section are "" when it has none.
func parseRef(uri string) (account, vault_, item, section, field string, err error) {
	return vault.ParseRef(uri)
}

// findVault finds the vault that a ref's account ("" if it names none) and
// vault name refer to.
func (aks *AccountKeychains) findVault(account, vaultName string, t *timer) (*AccountKeychain, string, error) {
	ak, err := aks.get(account, t)
	if err != nil {
		return nil, "", err
	}
	autoAccount := account == "" && os.Getenv("OPCLI_AUTO_ACCOUNT") != ""
	vaultUUID, err := ak.FindVaultByName(vaultName, autoAccount)
	if err != nil && autoAccount {
		// Vault not found in default account — try other signed-in accounts (display name only).
		var matches []struct {
			ak        *AccountKeychain
			vaultUUID string
		}
		for uuid := range aks.store.Accounts {
			if uuid == aks.defaultAccount {
				continue
			}
			otherAK, err2 := aks.get(uuid, t)
			if err2 != nil {
				continue
			}
			if vid, err2 := otherAK.FindVaultByName(vaultName, true); err2 == nil {
				matches = append(matches, struct {
					ak        *AccountKeychain
					vaultUUID string
				}{otherAK, vid})
			}
		}
		switch len(matches) {
		case 0:
			return nil, "", err // original error
		case 1:
			return matches[0].ak, matches[0].vaultUUID, nil
		default:
			return nil, "", fmt.Errorf("vault %q found in multiple accounts; specify account with op://account:%s/...", vaultName, vaultName)
		}
	}
	return ak, vaultUUID, err
}

// resolveRef resolves an op://[account:]vault/item/[section/]field URI to a
// secret value. As in `op`, the last part can instead name a file of the
// item, and then the value is the file's contents.
func resolveRef(aks *AccountKeychains, uri string, t *timer) (string, error) {
	if aks.remote {
		return aks.resolveRemote(uri)
	}
	account, vaultName, itemName, sectionName, fieldName, err := parseRef(uri)
	if err != nil {
		return "", err
	}
	ak, vaultUUID, err := aks.findVault(account, vaultName, t)
	if err != nil {
		return "", err
	}
	return ak.Resolve(vaultUUID, itemName, sectionName, fieldName)
}

func cmdList(accountFlag string) error {
	aks, err := openKeychains(accountFlag, nil)
	if err != nil {
		return err
	}
	defer aks.Close()

	if err := aks.authorize(Grant{Key: "list:" + aks.defaultAccount, Ref: "op://Vault names/every vault"}); err != nil {
		return err
	}
	ak, err := aks.get("", nil)
	if err != nil {
		return err
	}
	vaults, err := ak.Source().Vaults(ak.AccountUUID())
	if err != nil {
		return err
	}

	type vaultEntry struct {
		name string
		uuid string
	}
	var entries []vaultEntry

	for _, v := range vaults {
		// Hide System vaults (like op does)
		if v.VaultType == "S" {
			continue
		}

		displayName, _, err := ak.DecryptVaultName(&v)
		if err != nil {
			// Show partial info for vaults we can't decrypt
			entries = append(entries, vaultEntry{v.VaultUUID + " (decrypt failed)", v.VaultUUID})
			continue
		}

		entries = append(entries, vaultEntry{displayName, v.VaultUUID})
	}

	sort.Slice(entries, func(i, j int) bool {
		return strings.ToLower(entries[i].name) < strings.ToLower(entries[j].name)
	})

	fmt.Println("Vaults:")
	for _, e := range entries {
		fmt.Printf("  %s (%s)\n", e.name, e.uuid)
	}

	return nil
}

// concealed stands in for a concealed value in the output of `opcli get`.
const concealed = "<concealed>"

// cmdGet dumps an item as JSON. Unless reveal is set, the values 1Password
// conceals (passwords, one-time password secrets, private keys) are replaced
// with a placeholder: the structure of an item is usually what's wanted, and
// its secrets shouldn't land in a terminal or an agent's context on the way.
func cmdGet(uri string, reveal bool, accountFlag string) error {
	if !strings.HasPrefix(uri, "op://") {
		return fmt.Errorf("invalid URI: must start with op://")
	}
	parts := strings.Split(uri[5:], "/")
	if len(parts) < 2 {
		return fmt.Errorf("invalid URI: must be op://vault/item")
	}
	vaultName, itemName := parts[0], parts[1]

	aks, err := openKeychains(accountFlag, nil)
	if err != nil {
		return err
	}
	defer aks.Close()

	grant := Grant{
		Key: "get:" + aks.defaultAccount + ":" + vaultName + "/" + itemName,
		Ref: "op://" + vaultName + "/" + itemName + "/all but concealed fields",
	}
	if reveal {
		grant = Grant{
			Key: "get-reveal:" + aks.defaultAccount + ":" + vaultName + "/" + itemName,
			Ref: "op://" + vaultName + "/" + itemName + "/every field",
		}
	}
	if err := aks.authorize(grant); err != nil {
		return err
	}
	ak, err := aks.get("", nil) // default account
	if err != nil {
		return err
	}
	vaultUUID, err := ak.FindVaultByName(vaultName, false)
	if err != nil {
		return err
	}

	item, err := ak.FindItemByName(vaultUUID, itemName)
	if err != nil {
		return err
	}

	key, err := ak.VaultKey(vaultUUID)
	if err != nil {
		return err
	}

	decrypted, err := vault.DecryptEncryptedData(&item.EncDetails, key)
	if err != nil {
		return err
	}

	var details any
	decoder := json.NewDecoder(bytes.NewReader(decrypted))
	decoder.UseNumber()
	if err := decoder.Decode(&details); err != nil {
		return fmt.Errorf("item details are not JSON: %w", err)
	}

	if !reveal {
		masked := 0
		// conceal masks value if it is a secret. Empty values are left alone:
		// that a field is blank is worth seeing, and gives nothing away.
		conceal := func(value any) any {
			if value == nil || value == "" {
				return value
			}
			masked++
			return concealed
		}
		var walk func(v any)
		walk = func(v any) {
			switch v := v.(type) {
			case []any:
				for _, child := range v {
					walk(child)
				}
			case map[string]any:
				for key, child := range v {
					switch {
					// A field of a section: {"k": kind, "t": label, "v": value}.
					case key == "v" && (v["k"] == "concealed" || v["k"] == "sshKey"),
						// A top-level field: {"type": "P" for passwords, "name", "value"}.
						key == "value" && (v["type"] == "P" || v["type"] == "concealed" || v["type"] == "sshKey"),
						// The typed value of a field in 1Password's newer format:
						// {"value": {"concealed": "..."}}, likewise "totp".
						key == "concealed", key == "totp",
						// SSH key items, which keep the key in more than one place.
						key == "privateKey",
						// The keys to an item's files.
						key == "encryptionKey", key == "signingKey":
						v[key] = conceal(child)
					default:
						walk(child)
					}
				}
			}
		}
		walk(details)
		if item, ok := details.(map[string]any); ok {
			// Password items keep the password outside the fields.
			if _, ok := item["password"]; ok {
				item["password"] = conceal(item["password"])
			}
			if history, ok := item["passwordHistory"].([]any); ok {
				for _, entry := range history {
					if entry, ok := entry.(map[string]any); ok {
						entry["value"] = conceal(entry["value"])
					}
				}
			}
		}
		if masked > 0 {
			fmt.Fprintf(os.Stderr, "opcli: %d concealed value(s) shown as %s. Read one with `opcli read`, or all with `opcli get --reveal`.\n", masked, concealed)
		}
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(details)
}

func cmdInject(args []string, accountFlag string) error {
	var inFile, outFile string
	var fileMode fs.FileMode = 0600
	var force bool

	// Parse flags
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-i", "--in-file":
			if i+1 >= len(args) {
				return fmt.Errorf("missing argument for %s", args[i])
			}
			i++
			inFile = args[i]
		case "-o", "--out-file":
			if i+1 >= len(args) {
				return fmt.Errorf("missing argument for %s", args[i])
			}
			i++
			outFile = args[i]
		case "--file-mode":
			if i+1 >= len(args) {
				return fmt.Errorf("missing argument for %s", args[i])
			}
			i++
			mode, err := strconv.ParseUint(args[i], 8, 32)
			if err != nil {
				return fmt.Errorf("invalid file mode: %s", args[i])
			}
			fileMode = fs.FileMode(mode)
		case "-f", "--force":
			force = true
		default:
			if strings.HasPrefix(args[i], "-") {
				return fmt.Errorf("unknown flag: %s", args[i])
			}
		}
	}
	_ = force // unused for now, but matching op CLI interface

	// Read input
	var input []byte
	if inFile != "" {
		var err error
		input, err = os.ReadFile(inFile)
		if err != nil {
			return fmt.Errorf("failed to read input file: %w", err)
		}
	} else {
		var err error
		input, err = io.ReadAll(os.Stdin)
		if err != nil {
			return fmt.Errorf("failed to read stdin: %w", err)
		}
	}

	// Find op:// references - either {{ op://... }} or bare op://...
	// Allowed chars in references: a-zA-Z0-9, -, _, ., space, and / (path separator)
	// References end at any unsupported character (quotes, newlines, brackets, etc.)
	// The final character must be non-space to avoid capturing trailing spaces
	pattern := regexp.MustCompile(`\{\{\s*(op://[^}]*[^\s}])\s*\}\}|(op://(?:[a-zA-Z0-9_.-]+:)?[a-zA-Z0-9_./ -]*[a-zA-Z0-9_./-])`)
	matches := pattern.FindAllStringSubmatch(string(input), -1)

	if len(matches) == 0 {
		// No secrets to inject, just pass through
		if outFile != "" {
			return os.WriteFile(outFile, input, fileMode)
		}
		_, err := os.Stdout.Write(input)
		return err
	}

	// Collect unique URIs
	uris := make(map[string]bool)
	for _, m := range matches {
		uri := m[1] // braced: {{ op://... }}
		if uri == "" {
			uri = m[0] // bare: op://...
		}
		uris[uri] = true
	}

	// Open keychains for all lookups
	aks, err := openKeychains(accountFlag, nil)
	if err != nil {
		return err
	}
	defer aks.Close()

	if err := aks.authorizeRefs("inject", slices.Collect(maps.Keys(uris))...); err != nil {
		return err
	}

	// Resolve all secrets
	secrets := make(map[string]string)
	for uri := range uris {
		value, err := resolveRef(aks, uri, nil)
		if err != nil {
			return fmt.Errorf("failed to read %s: %w", uri, err)
		}
		secrets[uri] = value
	}

	// Replace all patterns with their values
	output := pattern.ReplaceAllStringFunc(string(input), func(match string) string {
		m := pattern.FindStringSubmatch(match)
		uri := m[1] // braced
		if uri == "" {
			uri = m[0] // bare
		}
		return secrets[uri]
	})

	// Write output
	if outFile != "" {
		return os.WriteFile(outFile, []byte(output), fileMode)
	}
	_, err = os.Stdout.WriteString(output)
	return err
}

func cmdRun(args []string, accountFlag string) (int, error) {
	var envFiles []string
	var noMasking, tui bool
	var cmdArgs []string

	// Parse flags until we hit -- or a non-flag argument
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			cmdArgs = args[i+1:]
			break
		}
		if arg == "-h" || arg == "--help" {
			printRunUsage()
			return 0, nil
		}
		if arg == "--env-file" && i+1 < len(args) {
			i++
			envFiles = append(envFiles, args[i])
		} else if strings.HasPrefix(arg, "--env-file=") {
			envFiles = append(envFiles, strings.TrimPrefix(arg, "--env-file="))
		} else if arg == "--no-masking" {
			noMasking = true
		} else if arg == "--tui" {
			tui = true
		} else if strings.HasPrefix(arg, "-") {
			return 0, fmt.Errorf("unknown flag: %s", arg)
		} else {
			cmdArgs = args[i:]
			break
		}
	}

	if len(cmdArgs) == 0 {
		printRunUsage()
		return 1, nil
	}

	// Collect environment: start with current env
	env := make(map[string]string)
	for _, e := range os.Environ() {
		if idx := strings.Index(e, "="); idx != -1 {
			env[e[:idx]] = e[idx+1:]
		}
	}

	// Load env files (later files override earlier)
	for _, f := range envFiles {
		fileEnv, err := parseEnvFile(f, env)
		if err != nil {
			return 0, fmt.Errorf("failed to read env file %s: %w", f, err)
		}
		for k, v := range fileEnv {
			env[k] = v
		}
	}

	// Find op:// references and collect secrets to resolve
	secretRefs := make(map[string]string) // env var name -> op:// URI
	for k, v := range env {
		expanded := os.Expand(v, func(name string) string {
			if val, ok := env[name]; ok {
				return val
			}
			return ""
		})
		env[k] = expanded

		if strings.HasPrefix(expanded, "op://") {
			secretRefs[k] = expanded
		}
	}

	// Check if arg substitution is enabled
	substituteArgs := env["OPCLI_RUN_SUBSTITUTE_ARGS"] == "1" || strings.EqualFold(env["OPCLI_RUN_SUBSTITUTE_ARGS"], "true")

	// Collect op:// references in args if substitution is enabled
	var argsHaveRefs bool
	if substituteArgs {
		for _, arg := range cmdArgs {
			if strings.Contains(arg, "op://") {
				argsHaveRefs = true
				break
			}
		}
	}

	// Resolve secrets if any
	var secretValues []string
	if len(secretRefs) > 0 || argsHaveRefs {
		aks, err := openKeychains(accountFlag, nil)
		if err != nil {
			return 0, err
		}

		uris := slices.Collect(maps.Values(secretRefs))
		if argsHaveRefs {
			opRefPattern := regexp.MustCompile(`op://(?:[a-zA-Z0-9_.-]+:)?[a-zA-Z0-9_./ -]*[a-zA-Z0-9_./-]`)
			for _, arg := range cmdArgs {
				uris = append(uris, opRefPattern.FindAllString(arg, -1)...)
			}
		}
		if err := aks.authorizeRefs("run", uris...); err != nil {
			aks.Close()
			return 0, err
		}

		for name, uri := range secretRefs {
			value, err := resolveRef(aks, uri, nil)
			if err != nil {
				aks.Close()
				return 0, fmt.Errorf("failed to resolve %s: %w", name, err)
			}
			secretValues = append(secretValues, value)
			env[name] = value
		}

		if argsHaveRefs {
			// Same pattern as inject's bare ref matching
			opRefPattern := regexp.MustCompile(`op://(?:[a-zA-Z0-9_.-]+:)?[a-zA-Z0-9_./ -]*[a-zA-Z0-9_./-]`)
			for i, arg := range cmdArgs {
				refs := opRefPattern.FindAllString(arg, -1)
				if len(refs) == 0 {
					continue
				}
				// Resolve each ref and collect for masking
				resolved := arg
				for _, uri := range refs {
					value, err := resolveRef(aks, uri, nil)
					if err != nil {
						aks.Close()
						return 0, fmt.Errorf("failed to resolve arg %q: %w", uri, err)
					}
					secretValues = append(secretValues, value)
					resolved = strings.Replace(resolved, uri, value, 1)
				}
				cmdArgs[i] = resolved
			}
		}

		aks.Close()
	}

	// Build final environment slice
	var finalEnv []string
	for k, v := range env {
		finalEnv = append(finalEnv, k+"="+v)
	}

	if tui {
		// Exec into the command (replaces this process, so TUIs work)
		binary, err := exec.LookPath(cmdArgs[0])
		if err != nil {
			return 0, err
		}
		return 0, syscall.Exec(binary, cmdArgs, finalEnv)
	}

	// Fork+exec with secret masking
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = finalEnv
	cmd.Stdin = os.Stdin

	if noMasking || len(secretValues) == 0 {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	} else {
		stdoutMask := newMaskingWriter(os.Stdout, secretValues)
		stderrMask := newMaskingWriter(os.Stderr, secretValues)
		cmd.Stdout = stdoutMask
		cmd.Stderr = stderrMask
		defer stdoutMask.Close()
		defer stderrMask.Close()
	}

	if err := cmd.Start(); err != nil {
		return 0, err
	}

	// Catch signals and forward them to the child. This prevents Go's
	// runtime from killing us before the child finishes its cleanup.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		for sig := range sigCh {
			cmd.Process.Signal(sig)
		}
	}()

	err := cmd.Wait()
	signal.Stop(sigCh)
	close(sigCh)

	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				// Child died from a signal — re-raise so our parent sees it too.
				sig := status.Signal()
				signal.Reset(sig)
				syscall.Kill(syscall.Getpid(), sig)
				return 128 + int(sig), nil
			}
			return exitErr.ExitCode(), nil
		}
		return 0, err
	}
	return 0, nil
}

// parseEnvFile parses a dotenv-style file and returns key-value pairs.
// Variables in values are expanded using the provided env map.
func parseEnvFile(path string, env map[string]string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	result := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		idx := strings.Index(line, "=")
		if idx == -1 {
			continue
		}

		key := strings.TrimSpace(line[:idx])
		value := strings.TrimSpace(line[idx+1:])

		// Strip surrounding quotes (double or single)
		if len(value) >= 2 && (value[0] == '"' && value[len(value)-1] == '"' || value[0] == '\'' && value[len(value)-1] == '\'') {
			value = value[1 : len(value)-1]
		}

		// Expand variables in the value using both env and already-parsed results
		value = os.Expand(value, func(name string) string {
			if val, ok := result[name]; ok {
				return val
			}
			if val, ok := env[name]; ok {
				return val
			}
			return ""
		})

		result[key] = value
	}

	return result, nil
}

type trieNode struct {
	children map[byte]*trieNode
}

// maskingWriter replaces secret values with <concealed by opcli> in output.
// It buffers data to handle secrets that might be split across Write calls.
type maskingWriter struct {
	w            io.Writer
	replacer     *strings.Replacer
	prefixTrie   *trieNode
	maxSecretLen int
	buf          []byte
}

func newMaskingWriter(w io.Writer, secrets []string) *maskingWriter {
	var pairs []string
	maxLen := 0
	root := &trieNode{children: make(map[byte]*trieNode)}
	for _, s := range secrets {
		if s != "" {
			pairs = append(pairs, s, "<concealed by opcli>")
			if len(s) > maxLen {
				maxLen = len(s)
			}
			node := root
			for i := range len(s) {
				if node.children[s[i]] == nil {
					node.children[s[i]] = &trieNode{children: make(map[byte]*trieNode)}
				}
				node = node.children[s[i]]
			}
		}
	}
	return &maskingWriter{
		w:            w,
		replacer:     strings.NewReplacer(pairs...),
		prefixTrie:   root,
		maxSecretLen: maxLen,
	}
}

func (m *maskingWriter) Write(p []byte) (n int, err error) {
	if m.maxSecretLen == 0 {
		return m.w.Write(p)
	}

	m.buf = append(m.buf, p...)
	m.buf = []byte(m.replacer.Replace(string(m.buf)))

	// Only hold back trailing bytes that could be the start of a secret.
	// Walk the trie for each suffix (longest first); stop at the first match.
	holdBack := 0
	maxCheck := m.maxSecretLen - 1
	if maxCheck > len(m.buf) {
		maxCheck = len(m.buf)
	}
	for suffixStart := len(m.buf) - maxCheck; suffixStart < len(m.buf) && holdBack == 0; suffixStart++ {
		node := m.prefixTrie
		for i := suffixStart; i < len(m.buf); i++ {
			node = node.children[m.buf[i]]
			if node == nil {
				break
			}
		}
		if node != nil {
			holdBack = len(m.buf) - suffixStart
		}
	}
	safeLen := len(m.buf) - holdBack
	if safeLen <= 0 {
		return len(p), nil
	}

	if _, err := m.w.Write(m.buf[:safeLen]); err != nil {
		return len(p), err
	}

	m.buf = m.buf[safeLen:]
	return len(p), nil
}

func (m *maskingWriter) Close() error {
	if len(m.buf) == 0 {
		return nil
	}
	_, err := m.w.Write([]byte(m.replacer.Replace(string(m.buf))))
	m.buf = nil
	return err
}

func printRunUsage() {
	fmt.Fprintln(os.Stderr, "Usage: opcli run [--env-file=<file>]... [--tui] [--no-masking] -- <command>...")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Run a command with secrets loaded as environment variables.")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Scans environment variables for op:// secret references and resolves them")
	fmt.Fprintln(os.Stderr, "before running the command. Secrets in stdout/stderr are masked by default.")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Flags:")
	fmt.Fprintln(os.Stderr, "  --env-file <file>  Load environment from a dotenv file (can be repeated)")
	fmt.Fprintln(os.Stderr, "  --tui              Exec into the command (for TUI apps like claude)")
	fmt.Fprintln(os.Stderr, "  --no-masking       Show secrets in command output (don't mask)")
	fmt.Fprintln(os.Stderr, "  -h, --help         Show this help message")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Environment file precedence:")
	fmt.Fprintln(os.Stderr, "  - Later --env-file arguments override earlier ones")
	fmt.Fprintln(os.Stderr, "  - Env files override shell environment variables")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Variable substitution:")
	fmt.Fprintln(os.Stderr, "  Secret references can use $VAR syntax: op://$VAULT/item/field")
}
