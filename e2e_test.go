package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

var (
	buildOnce   sync.Once
	buildErr    error
	testBinPath string

	// Set when the test binary is unsigned and so can't use the keychain.
	fileKeychainEnv []string
)

func buildTestBinary() (string, error) {
	buildOnce.Do(func() {
		// With a signing identity (as in CI), test the signed bundle against
		// the real keychain. Without one, test the bare binary and have it
		// keep its credentials in files.
		target, path := "sign-test", "./opcli-test.app/Contents/MacOS/opcli-test"
		if os.Getenv("SIGN_IDENTITY") == "" {
			target, path = "opcli-test", "./opcli-test"
			fileKeychainEnv = []string{"OPCLI_TEST_FILE_KEYCHAIN=1"}
		}
		testBinPath, buildErr = filepath.Abs(path)
		if buildErr != nil {
			return
		}

		cmd := exec.Command("make", target)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			buildErr = fmt.Errorf("failed to build test binary: %v\nstderr: %s", err, stderr.String())
			return
		}
	})
	return testBinPath, buildErr
}

// testEnv holds environment setup for e2e tests
type testEnv struct {
	binPath         string
	testDB          *TestDatabase
	tmpDir          string
	dataDir         string
	sessionKey      string
	keychainService string
}

func setupTestEnv(t testing.TB, fromV1 bool) *testEnv {
	t.Helper()

	// Build the test binary (cached across test runs)
	binPath, err := buildTestBinary()
	if err != nil {
		t.Fatalf("failed to build test binary: %v", err)
	}

	// Create temp directory for test files
	tmpDir, err := os.MkdirTemp("", "opcli-e2e-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}

	// Create test database
	testDB, err := CreateTestDatabase(tmpDir, fromV1)
	if err != nil {
		os.RemoveAll(tmpDir)
		t.Fatalf("failed to create test database: %v", err)
	}

	// Create isolated data directory for sessions
	dataDir := filepath.Join(tmpDir, "data")

	// Each test env gets its own keychain namespace to avoid races between
	// TestE2E and TestE2E_Migrated (which run in parallel).
	keychainService := fmt.Sprintf("opcli-test-%s", filepath.Base(tmpDir))

	env := &testEnv{
		binPath:         binPath,
		testDB:          testDB,
		tmpDir:          tmpDir,
		dataDir:         dataDir,
		sessionKey:      "e2e-test-session",
		keychainService: keychainService,
	}

	// Store credentials in keychain for all accounts
	for _, acct := range testDB.Accounts {
		cmd := exec.Command(binPath, "test-store-creds")
		cmd.Env = append(cleanEnv(),
			"OPCLI_DB_PATH="+testDB.Path,
			"OPCLI_TEST_DATA_DIR="+dataDir,
			"OPCLI_TEST_KEYCHAIN_SERVICE="+keychainService,
			"OPCLI_TEST_ACCOUNT_UUID="+acct.UUID,
			"OPCLI_TEST_PASSWORD="+acct.Password,
			"OPCLI_TEST_EMAIL="+acct.Email,
			"OPCLI_TEST_SHORTHAND="+acct.Shorthand,
			"OPCLI_TEST_URL="+acct.URL,
		)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			testDB.Cleanup()
			os.RemoveAll(tmpDir)
			t.Fatalf("failed to store test credentials for %s: %v\nstderr: %s", acct.UUID, err, stderr.String())
		}
	}

	// Verify credentials are readable AND pre-cache each account's symmetric key.
	//
	// Parallel subtests share this env's single keychain credential entry. If any
	// subtest is the first to touch a given account, the CLI derives that account's
	// symkey and writes it back via SetCachedSymKey — that write races with other
	// subtests' concurrent reads of the same keychain entry and can surface as
	// transient OSStatus errors (observed: -67701, -25299 under load). Pre-caching
	// every account here, sequentially, makes all parallel subtest invocations
	// read-only against the shared keychain entry, eliminating the race.
	for _, acct := range testDB.Accounts {
		ref, err := firstReadableRef(acct)
		if err != nil {
			t.Fatalf("no readable ref for account %s: %v", acct.Shorthand, err)
		}
		verifyCmd := exec.Command(binPath, "read", ref)
		verifyCmd.Env = env.baseEnv()
		var verifyErr bytes.Buffer
		verifyCmd.Stderr = &verifyErr
		if err := verifyCmd.Run(); err != nil {
			t.Fatalf("credentials stored but not readable for %s: %v\nstderr: %s",
				acct.Shorthand, err, verifyErr.String())
		}
	}

	return env
}

// firstReadableRef returns an op:// reference pointing at some field of some
// item in some vault of the given account. Used by setupTestEnv to exercise
// decryption for every account (to warm the symkey cache).
func firstReadableRef(acct *TestAccount) (string, error) {
	for _, v := range acct.Vaults {
		for _, item := range v.Items {
			for fieldName := range item.Fields {
				return fmt.Sprintf("op://%s:%s/%s/%s",
					acct.Shorthand, v.Name, item.Title, fieldName), nil
			}
		}
	}
	return "", fmt.Errorf("account %s has no vault/item/field", acct.Shorthand)
}

func (e *testEnv) cleanup(t testing.TB) {
	t.Helper()

	// Delete the entire namespaced keychain entry
	cmd := exec.Command(e.binPath, "test-delete-all-creds")
	cmd.Env = append(cleanEnv(),
		"OPCLI_TEST_DATA_DIR="+e.dataDir,
		"OPCLI_TEST_KEYCHAIN_SERVICE="+e.keychainService,
	)
	cmd.Run() // ignore errors

	e.testDB.Cleanup()
	os.RemoveAll(e.tmpDir)
}

// cleanEnv returns os.Environ() with all OPCLI_ vars stripped,
// so tests aren't affected by the user's configuration, plus the one that
// tells an unsigned test binary where to keep its credentials.
func cleanEnv() []string {
	var env []string
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "OPCLI_") {
			env = append(env, v)
		}
	}
	return append(env, fileKeychainEnv...)
}

// baseEnv returns the base environment for CLI commands.
func (e *testEnv) baseEnv() []string {
	return append(cleanEnv(),
		"OPCLI_DB_PATH="+e.testDB.Path,
		"OPCLI_TEST_DATA_DIR="+e.dataDir,
		"OPCLI_TEST_SESSION_KEY="+e.sessionKey,
		"OPCLI_TEST_KEYCHAIN_SERVICE="+e.keychainService,
	)
}

// runCLI runs the CLI with the given args in workDir and returns stdout, stderr, and exit code
func (e *testEnv) runCLI(workDir, stdin string, extraEnv map[string]string, args ...string) (stdout, stderr string, exitCode int) {
	cmd := exec.Command(e.binPath, args...)
	cmd.Env = e.baseEnv()
	for k, v := range extraEnv {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.Dir = workDir
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	exitCode = 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		}
	}

	return outBuf.String(), errBuf.String(), exitCode
}

type yamlTestCase struct {
	Name      string            `yaml:"name"`
	Args      []string          `yaml:"args"`
	Stdin     string            `yaml:"stdin"`
	Out       string            `yaml:"out"`
	OutPrefix string            `yaml:"outPrefix"`
	Err       string            `yaml:"err"`
	ErrPrefix string            `yaml:"errPrefix"`
	ErrSuffix string            `yaml:"errSuffix"`
	Code      int               `yaml:"code"`
	Files     map[string]string `yaml:"files"`
	Env       map[string]string `yaml:"env"`
	Outputs   map[string]struct {
		Content string      `yaml:"content"`
		Mode    os.FileMode `yaml:"mode"`
	} `yaml:"outputs"`
}

func loadTestCases(t *testing.T) map[string][]yamlTestCase {
	t.Helper()
	data, err := os.ReadFile("testdata/e2e_tests.yaml")
	if err != nil {
		t.Fatalf("failed to read test cases: %v", err)
	}
	var tests map[string][]yamlTestCase
	if err := yaml.Unmarshal(data, &tests); err != nil {
		t.Fatalf("failed to parse test cases: %v", err)
	}
	return tests
}

func TestE2E(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })

	runTestCases(t, env, loadTestCases(t))
}

func TestE2E_Migrated(t *testing.T) {
	env := setupTestEnv(t, true)
	t.Cleanup(func() { env.cleanup(t) })

	runTestCases(t, env, loadTestCases(t))
}

func TestE2E_UnsupportedDBVersion(t *testing.T) {
	env := setupTestEnv(t, true)
	t.Cleanup(func() { env.cleanup(t) })

	// Downgrade the DB to version 4 (unsupported)
	db, err := sql.Open("sqlite3", env.testDB.Path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("UPDATE config SET value = 4 WHERE name = 'version'")
	db.Close()
	if err != nil {
		t.Fatal(err)
	}

	_, stderr, code := env.runCLI("", "", nil, "read", "op://Private/MyLogin/password")
	if code == 0 {
		t.Error("expected non-zero exit code")
	}
	if !strings.Contains(stderr, "unsupported database version 4") {
		t.Errorf("expected unsupported version error, got: %s", stderr)
	}
}

func runTestCases(t *testing.T, env *testEnv, allTests map[string][]yamlTestCase) {
	t.Helper()
	for command, tests := range allTests {
		t.Run(command, func(t *testing.T) {
			for _, tc := range tests {
				tc := tc // capture for parallel
				t.Run(tc.Name, func(t *testing.T) {
					t.Parallel()
					// Create temp dir for this test case
					workDir, err := os.MkdirTemp("", "opcli-test-*")
					if err != nil {
						t.Fatalf("failed to create work dir: %v", err)
					}
					defer os.RemoveAll(workDir)

					// Write input files
					for name, content := range tc.Files {
						if err := os.WriteFile(filepath.Join(workDir, name), []byte(content), 0600); err != nil {
							t.Fatalf("failed to write file %s: %v", name, err)
						}
					}

					stdout, stderr, code := env.runCLI(workDir, tc.Stdin, tc.Env, tc.Args...)
					// Errors on a migrated DB carry an extra note; expectations are shared with the unmigrated run.
					stderr = regexp.MustCompile(`(?m)^Note: this 1Password database is at schema.*\n`).ReplaceAllString(stderr, "")

					if code != tc.Code {
						t.Errorf("exit code: got %d, want %d\nstderr: %s", code, tc.Code, stderr)
					}

					if tc.Out != "" && stdout != tc.Out {
						t.Errorf("stdout:\ngot:  %q\nwant: %q", stdout, tc.Out)
					}

					if tc.OutPrefix != "" && !strings.HasPrefix(stdout, tc.OutPrefix) {
						t.Errorf("stdout:\ngot:  %q\nwant prefix: %q", stdout, tc.OutPrefix)
					}

					if tc.Err != "" && stderr != tc.Err {
						t.Errorf("stderr:\ngot:  %q\nwant: %q", stderr, tc.Err)
					}

					if tc.ErrPrefix != "" && !strings.HasPrefix(stderr, tc.ErrPrefix) {
						t.Errorf("stderr:\ngot:  %q\nwant prefix: %q", stderr, tc.ErrPrefix)
					}

					if tc.ErrSuffix != "" && !strings.HasSuffix(stderr, tc.ErrSuffix) {
						t.Errorf("stderr:\ngot:  %q\nwant suffix: %q", stderr, tc.ErrSuffix)
					}

					// Check output files
					for name, expected := range tc.Outputs {
						path := filepath.Join(workDir, name)
						content, err := os.ReadFile(path)
						if err != nil {
							t.Fatalf("failed to read output file %s: %v", name, err)
						}
						if string(content) != expected.Content {
							t.Errorf("file %s content:\ngot:  %q\nwant: %q", name, string(content), expected.Content)
						}
						info, err := os.Stat(path)
						if err != nil {
							t.Fatalf("failed to stat output file %s: %v", name, err)
						}
						if info.Mode().Perm() != expected.Mode {
							t.Errorf("file %s mode: got %o, want %o", name, info.Mode().Perm(), expected.Mode)
						}
					}
				})
			}
		})
	}
}

// With OPCLI_AUTO_ACCOUNT, a ref can resolve in an account other than the
// default one. Approving the ref covers that: there is no second prompt for
// the other account, now or on the next read.
func TestE2E_AutoAccountOneApproval(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	promptLog := filepath.Join(env.tmpDir, "prompts")

	for i := range 2 {
		_, stderr, code := env.runCLI("", "", map[string]string{
			"OPCLI_AUTO_ACCOUNT":      "1",
			"OP_ACCOUNT":              "my",
			"OPCLI_TEST_SESSION_KEY":  "auto-account-test",
			"OPCLI_TEST_TOUCHID_LOG":  promptLog,
		}, "read", "op://Shared/Work Login/password")
		if code != 0 {
			t.Fatalf("read %d: exit code %d; stderr: %s", i, code, stderr)
		}
	}
	prompts, err := os.ReadFile(promptLog)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(prompts), "\n"); n != 1 {
		t.Errorf("expected 1 Touch ID prompt, got %d: %s", n, prompts)
	}
}

// With no cached session, a refused Touch ID must exit with exitAuthRefused,
// not 1: git's signing wrapper commits unsigned on that code alone.
func TestE2E_TouchIDFail(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	os.Remove(filepath.Join(env.dataDir, "sessions.json"))

	_, stderr, code := env.runCLI("", "", map[string]string{
		"OP_ACCOUNT":              "my",
		"OPCLI_TEST_SESSION_KEY":  "touchid-fail-test",
		"OPCLI_TEST_TOUCHID_FAIL": "1",
	}, "read", "op://Shared/Work Login/password")
	if code != exitAuthRefused {
		t.Errorf("expected exit code %d, got %d; stderr: %s", exitAuthRefused, code, stderr)
	}
	if !strings.Contains(stderr, "authentication failed or cancelled") {
		t.Errorf("expected the auth failure message, got stderr: %s", stderr)
	}
}

// `get` shows an item's structure without its secrets, unless asked.
func TestE2E_GetConceals(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })

	stdout, stderr, code := env.runCLI("", "", nil, "get", "op://Private/Test Login")
	if code != 0 {
		t.Fatalf("get: exit code %d; stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "testuser") || !strings.Contains(stdout, `"value": "<concealed>"`) || strings.Contains(stdout, "secret123") {
		t.Errorf("get should show the username and conceal the password, got: %s", stdout)
	}
	if !strings.Contains(stderr, "--reveal") {
		t.Errorf("get should say how to see concealed values, got stderr: %s", stderr)
	}

	stdout, stderr, code = env.runCLI("", "", nil, "get", "op://Private/Test SSH Key")
	if code != 0 {
		t.Fatalf("get: exit code %d; stderr: %s", code, stderr)
	}
	if strings.Contains(stdout, "PRIVATE KEY") {
		t.Errorf("get should conceal an SSH private key, got: %s", stdout)
	}

	stdout, stderr, code = env.runCLI("", "", nil, "get", "--reveal", "op://Private/Test Login")
	if code != 0 {
		t.Fatalf("get --reveal: exit code %d; stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "secret123") {
		t.Errorf("get --reveal should show the password, got: %s", stdout)
	}
}

// Touch ID approves refs, not terminals: an approval covers exactly what its
// prompt listed, for the terminal session it was given in.
func TestE2E_ApprovalScope(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	promptLog := filepath.Join(env.tmpDir, "prompts")

	// run runs opcli in the given terminal session and returns its exit code
	// and the Touch ID prompts it put up (their payloads, one per line).
	run := func(sessionKey string, touchIDFails bool, args ...string) (int, string) {
		os.Remove(promptLog)
		extraEnv := map[string]string{"OPCLI_TEST_SESSION_KEY": sessionKey, "OPCLI_TEST_TOUCHID_LOG": promptLog}
		if touchIDFails {
			extraEnv["OPCLI_TEST_TOUCHID_FAIL"] = "1"
		}
		_, _, code := env.runCLI("", "", extraEnv, args...)
		prompts, err := os.ReadFile(promptLog)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return code, string(prompts)
	}
	const (
		password = "op://Private/Test Login/password"
		username = "op://Private/Test Login/username"
	)

	if code, prompts := run("terminal 1", false, "read", password); code != 0 || !strings.Contains(prompts, `"Test Login/password"`) {
		t.Fatalf("first read: exit code %d, prompts: %s", code, prompts)
	}
	if code, prompts := run("terminal 1", true, "read", password); code != 0 || prompts != "" {
		t.Errorf("an approved ref should not need Touch ID again: exit code %d, prompts: %s", code, prompts)
	}

	for name, args := range map[string][]string{
		"another field of the same item": {"read", username},
		"the whole item":                 {"get", "op://Private/Test Login"},
		"the vault list":                 {"list"},
	} {
		if code, prompts := run("terminal 1", true, args...); code != exitAuthRefused || prompts == "" {
			t.Errorf("%s should need its own approval: exit code %d, prompts: %s", name, code, prompts)
		}
	}
	if code, _ := run("terminal 2", true, "read", password); code != exitAuthRefused {
		t.Errorf("another terminal should need its own approval: exit code %d", code)
	}

	// A command that needs several refs asks only for the unapproved ones.
	code, prompts := run("terminal 1", false, "run", "--env-file", "/dev/null", "--", "true")
	if code != 0 || prompts != "" {
		t.Fatalf("run with no refs: exit code %d, prompts: %s", code, prompts)
	}
	envFile := filepath.Join(env.tmpDir, "approval-scope.env")
	if err := os.WriteFile(envFile, []byte("A="+password+"\nB="+username+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	code, prompts = run("terminal 1", false, "run", "--env-file", envFile, "--", "true")
	if code != 0 || !strings.Contains(prompts, `"Test Login/username"`) || strings.Contains(prompts, `"Test Login/password"`) {
		t.Errorf("run with one approved ref and one new: exit code %d, prompts: %s", code, prompts)
	}
}

// A ref can name a file of an item: a Document item's own, or one attached in
// a section. The 1Password app keeps the ones it has downloaded, encrypted,
// in files/<account>/<document ID> next to its database.
func TestE2E_ReadFile(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })

	// The key and nonce that testdb.yaml's "Test Document" gives its files.
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(filepath.Dir(env.testDB.Path), "files", "test-account-uuid-1234")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	document := "not text: \x00\xff\xfe\n\n" // no file is too binary, and none gains or loses a byte
	for id, contents := range map[string]string{"testdocumentid": document, "testattachmentid": "attached"} {
		if err := os.WriteFile(filepath.Join(dir, id), gcm.Seal(nil, make([]byte, 12), []byte(contents), nil), 0600); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		args []string
		out  string
	}{
		{[]string{"read", "op://Private/Test Document/cert.p12"}, document + "\n"},
		{[]string{"read", "-n", "op://Private/Test Document/cert.p12"}, document},
		{[]string{"read", "op://Private/Test Document/cert.p12", "--no-newline"}, document},
		{[]string{"read", "op://Private/Test Document/attached.txt"}, "attached\n"},
		{[]string{"read", "op://Private/Test Document/Extra/attached.txt"}, "attached\n"},
		{[]string{"read", "-n", "op://Private/Test Login/password"}, "secret123"},
	} {
		if out, stderr, code := env.runCLI("", "", nil, tc.args...); out != tc.out || code != 0 {
			t.Errorf("%q: exit code %d, stdout %q, stderr: %s", tc.args, code, out, stderr)
		}
	}
	for ref, want := range map[string]string{
		"op://Private/Test Document/elsewhere.txt":  `file "elsewhere.txt" has not been downloaded to this Mac`,
		"op://Private/Test Document/Extra/cert.p12": `field not found in section "Extra": cert.p12`,
		"op://Private/Test Document/nosuch.txt":     "field not found: nosuch.txt",
	} {
		if _, stderr, code := env.runCLI("", "", nil, "read", ref); code != 1 || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit code %d, stderr: %s", ref, code, stderr)
		}
	}

	// --out-file writes exactly the value, and says where.
	outFile := filepath.Join(env.tmpDir, "cert.p12")
	check := func(wantMode os.FileMode, args ...string) {
		t.Helper()
		args = append([]string{"read", "op://Private/Test Document/cert.p12"}, args...)
		if out, stderr, code := env.runCLI("", "", nil, args...); out != outFile+"\n" || code != 0 {
			t.Fatalf("%q: exit code %d, stdout %q, stderr: %s", args, code, out, stderr)
		}
		contents, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(outFile)
		if err != nil {
			t.Fatal(err)
		}
		if string(contents) != document || info.Mode() != wantMode {
			t.Errorf("%q wrote %q with mode %v", args, contents, info.Mode())
		}
	}
	check(0600, "--out-file", outFile)
	if _, stderr, code := env.runCLI("", "", nil, "read", "-o", outFile, "op://Private/Test Document/cert.p12"); code != 1 || !strings.Contains(stderr, "use --force") {
		t.Errorf("overwriting without --force: exit code %d, stderr: %s", code, stderr)
	}
	check(0640, "-f", "-o", outFile, "--file-mode=0640")

	// get shows that the files are there, not the keys to them.
	out, stderr, code := env.runCLI("", "", nil, "get", "op://Private/Test Document")
	if code != 0 || !strings.Contains(out, "cert.p12") || strings.Contains(out, "AAECAwQF") {
		t.Errorf("get: exit code %d, stdout: %s, stderr: %s", code, out, stderr)
	}
}

// A vault's "opcli always-allowed refs" note lists refs into that vault that
// need no Touch ID, ever.
func TestE2E_AlwaysAllowedRefs(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })

	// Touch ID fails here, so only what needs no approval can be read.
	read := func(autoAccount string, ref string) (string, int) {
		stdout, _, code := env.runCLI("", "", map[string]string{
			"OPCLI_AUTO_ACCOUNT":      autoAccount,
			"OPCLI_TEST_SESSION_KEY":  "always-allowed-test",
			"OPCLI_TEST_TOUCHID_FAIL": "1",
		}, "read", ref)
		return stdout, code
	}
	for _, ref := range []string{"op://work:Shared/Robot Token/token", "op://Shared/Robot Token/token"} {
		if out, code := read("1", ref); out != "robot-token-789\n" || code != 0 {
			t.Errorf("%s is always allowed: exit code %d, stdout: %s", ref, code, out)
		}
	}
	for name, ref := range map[string]string{
		"a ref the note doesn't list":      "op://work:Shared/Work Login/password",
		"the note itself":                  "op://work:Shared/opcli always-allowed refs/notesPlain",
		"a ref that another vault's note lists": "op://Private/Test Login/password",
		"a ref into a vault that isn't there":   "op://NoSuchVault/Robot Token/token",
	} {
		if _, code := read("", ref); code != exitAuthRefused {
			t.Errorf("%s should need approval: exit code %d", name, code)
		}
	}

	// A ref can be in quotes, and can be allowed for one command only.
	if out, code := read("", "op://work:Shared/Quoted/token"); out != "quoted-token\n" || code != 0 {
		t.Errorf("a quoted ref is always allowed: exit code %d, stdout: %s", code, out)
	}
	if _, code := read("", "op://work:Shared/Run Only/token"); code != exitAuthRefused {
		t.Errorf("read of a ref allowed for run should need approval: exit code %d", code)
	}
	if out, _, code := env.runCLI("", "", map[string]string{
		"T":                       "op://work:Shared/Run Only/token",
		"OPCLI_TEST_SESSION_KEY":  "always-allowed-test",
		"OPCLI_TEST_TOUCHID_FAIL": "1",
	}, "run", "--no-masking", "--", "sh", "-c", "echo $T"); out != "run-only-token\n" || code != 0 {
		t.Errorf("run of a ref allowed for run: exit code %d, stdout: %s", code, out)
	}

	// A command reading both asks for the one that isn't allowed, only.
	promptLog := filepath.Join(env.tmpDir, "prompts")
	envFile := filepath.Join(env.tmpDir, "always-allowed.env")
	if err := os.WriteFile(envFile, []byte("A=op://work:Shared/Robot Token/token\nB=op://work:Shared/Work Login/password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := env.runCLI("", "", map[string]string{
		"OPCLI_TEST_SESSION_KEY": "always-allowed-test",
		"OPCLI_TEST_TOUCHID_LOG": promptLog,
	}, "run", "--env-file", envFile, "--", "true")
	prompts, err := os.ReadFile(promptLog)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 || !strings.Contains(string(prompts), `"Work Login/password"`) || strings.Contains(string(prompts), "Robot Token") {
		t.Errorf("run with one allowed ref and one not: exit code %d, stderr: %s, prompts: %s", code, stderr, prompts)
	}
}

// Approvals are given to the nearest coding agent among opcli's ancestors:
// what one run of an agent was approved for, another has to ask for again.
// The agents here are shells running under the name "claude".
func TestE2E_AgentScope(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	promptLog := filepath.Join(env.tmpDir, "prompts")

	// agent runs a fake agent that reads the same ref twice, and returns
	// the Touch ID prompts that resulted.
	agent := func() string {
		os.Remove(promptLog)
		cmd := exec.Command("/bin/sh", "-c", `exec -a claude /bin/sh -c '"$0" read "$1" && "$0" read "$1"; exit $?' "$0" "$1"`,
			env.binPath, "op://Private/Test Login/password")
		cmd.Env = append(env.baseEnv(), "OPCLI_TEST_SESSION_KEY=", "OPCLI_TEST_TOUCHID_LOG="+promptLog)
		if out, err := cmd.CombinedOutput(); err != nil || string(out) != "secret123\nsecret123\n" {
			t.Fatalf("agent: %v: %s", err, out)
		}
		prompts, err := os.ReadFile(promptLog)
		if err != nil {
			t.Fatal(err)
		}
		return string(prompts)
	}
	for i := range 2 {
		prompts := agent()
		if strings.Count(prompts, "\n") != 1 || !strings.Contains(prompts, `"agent":"claude"`) || !strings.Contains(prompts, `"noun":"this Claude Code session"`) {
			t.Errorf("agent %d: expected one prompt, naming its Claude Code session, got: %s", i, prompts)
		}
	}
}

// sessions.json is writable (and readable) by any process running as the
// user, so an approval only counts if its MAC checks out against the secret
// in the keychain, and the file doesn't say what the approvals are for.
// OPCLI_TEST_TOUCHID_FAIL makes "this was already approved" observable: the
// read succeeds only if no Touch ID prompt was needed.
func TestE2E_SessionTampering(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	sessionsFile := filepath.Join(env.dataDir, "sessions.json")
	const ref = "op://Private/Test Login/password"

	read := func(touchIDFails bool) int {
		extraEnv := map[string]string{"OPCLI_TEST_SESSION_KEY": "session-tampering-test"}
		if touchIDFails {
			extraEnv["OPCLI_TEST_TOUCHID_FAIL"] = "1"
		}
		_, _, code := env.runCLI("", "", extraEnv, "read", ref)
		return code
	}

	os.Remove(sessionsFile)
	if code := read(false); code != 0 {
		t.Fatalf("getting an approval: exit code %d", code)
	}
	if code := read(true); code != 0 {
		t.Fatalf("a real approval should not need Touch ID, got exit code %d", code)
	}

	data, err := os.ReadFile(sessionsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Private", "Test Login", "password", "session-tampering-test"} {
		if strings.Contains(string(data), name) {
			t.Errorf("sessions.json mentions %q: %s", name, data)
		}
	}
	var store SessionStore
	if err := json.Unmarshal(data, &store); err != nil {
		t.Fatal(err)
	}
	if len(store.Approvals) != 1 {
		t.Fatalf("expected 1 approval, got: %s", data)
	}

	// Moving a real approval's timestamps (to outlive the inactivity timeout).
	for _, a := range store.Approvals {
		a.LastAccess = a.LastAccess.Add(time.Minute)
	}
	data, err = json.Marshal(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sessionsFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	if code := read(true); code != exitAuthRefused {
		t.Errorf("approval with edited last_access: expected exit code %d, got %d", exitAuthRefused, code)
	}
}

// `plugin run` provisions the configured item's credential to the executable
// the way the upstream shell plugin for it says to. (`plugin init`, which
// writes the configs, is an interactive TUI: tested by hand.)
func TestE2E_PluginRun(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	vault := env.testDB.Vaults["Private"]

	// Stand-ins for the real CLIs, reporting what they were given.
	binDir := filepath.Join(env.tmpDir, "bin")
	if err := os.Mkdir(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string]string{
		"gh":     `echo "token=$GH_TOKEN args=$*"; exit 7`,
		"fly":    `echo "fly token=$FLY_ACCESS_TOKEN"`,
		"flyctl": `echo "flyctl token=$FLY_ACCESS_TOKEN"`,
		"mysql": `for last; do :; done; echo "args=${*%%=*}"; cat "${last#--defaults-file=}"; echo "${last#--defaults-file=}" >&2`,
	} {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\n"+script+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	extraEnv := map[string]string{"PATH": binDir + ":" + os.Getenv("PATH")}

	writeConfig := func(dir, plugin, credType, item string, fields string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		config := fmt.Sprintf(`{"account_id": %q, "credentials": [{"plugin": %q, "credential_type": %q, "usage_id": %q, "vault_id": %q, "item_id": %q, "fields": %s}]}`,
			env.testDB.AccountUUID, plugin, credType, credType, vault.UUID, vault.Items[item].UUID, fields)
		if err := os.WriteFile(filepath.Join(dir, plugin+".json"), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
	}
	globalDir := filepath.Join(env.dataDir, "plugins")
	workDir := filepath.Join(env.tmpDir, "work")
	if err := os.MkdirAll(filepath.Join(workDir, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	run := func(dir string, args ...string) (string, string, int) {
		return env.runCLI(dir, "", extraEnv, append([]string{"plugin", "run", "--"}, args...)...)
	}

	// Not configured: commands that need no credential still run; others fail (there's no terminal to ask in).
	if out, stderr, code := run(workDir, "gh", "--version"); out != "token= args=--version\n" || code != 7 {
		t.Errorf("unconfigured gh --version: out=%q stderr=%q code=%d", out, stderr, code)
	}
	if _, stderr, code := run(workDir, "gh", "api", "user"); code != 1 || !strings.Contains(stderr, "no credential configured for gh") {
		t.Errorf("unconfigured gh api: stderr=%q code=%d", stderr, code)
	}
	if _, stderr, code := run(workDir, "nosuchcli"); code != 1 || !strings.Contains(stderr, `no shell plugin for "nosuchcli"`) {
		t.Errorf("unknown executable: stderr=%q code=%d", stderr, code)
	}

	// Global config, with a field mapping (the item's field is "credential", the plugin wants "Token").
	// The executable's exit code and its own --account flag pass through.
	writeConfig(globalDir, "github", "personal_access_token", "Test API Key", `{"Token": "credential"}`)
	if out, stderr, code := run(workDir, "gh", "api", "--account", "x"); out != "token=api-key-12345 args=api --account x\n" || code != 7 {
		t.Errorf("gh with global config: out=%q stderr=%q code=%d", out, stderr, code)
	}

	// Shim: a symlink to opcli named gh, ahead of the real gh on the PATH, is
	// `plugin run -- gh`. All of its arguments belong to gh.
	{
		shimDir := filepath.Join(env.tmpDir, "shims")
		if err := os.Mkdir(shimDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(env.binPath, filepath.Join(shimDir, "gh")); err != nil {
			t.Fatal(err)
		}
		shim := *env
		shim.binPath = filepath.Join(shimDir, "gh")
		shimEnv := map[string]string{"PATH": shimDir + ":" + extraEnv["PATH"]}
		if out, stderr, code := shim.runCLI(workDir, "", shimEnv, "api", "--account", "x"); out != "token=api-key-12345 args=api --account x\n" || code != 7 {
			t.Errorf("gh shim: out=%q stderr=%q code=%d", out, stderr, code)
		}
		if out, stderr, code := shim.runCLI(workDir, "", shimEnv, "--version"); out != "token= args=--version\n" || code != 7 {
			t.Errorf("gh shim --version: out=%q stderr=%q code=%d", out, stderr, code)
		}
		// The alias form works with the shim on the PATH too.
		if out, stderr, code := env.runCLI(workDir, "", shimEnv, "plugin", "run", "--", "gh", "api"); out != "token=api-key-12345 args=api\n" || code != 7 {
			t.Errorf("plugin run with gh shim on PATH: out=%q stderr=%q code=%d", out, stderr, code)
		}
	}

	// unauthenticated_parents: run by a listed program (here, this test
	// binary), the executable gets no credential. Other parents still do.
	{
		path := filepath.Join(globalDir, "github.json")
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for parent, want := range map[string]string{filepath.Base(os.Args[0]): "token= args=api\n", "someone-else": "token=api-key-12345 args=api\n"} {
			config := strings.Replace(string(original), "{", fmt.Sprintf(`{"unauthenticated_parents": [%q], `, parent), 1)
			if err := os.WriteFile(path, []byte(config), 0600); err != nil {
				t.Fatal(err)
			}
			if out, stderr, code := run(workDir, "gh", "api"); out != want || code != 7 {
				t.Errorf("gh with unauthenticated_parents [%s]: out=%q stderr=%q code=%d", parent, out, stderr, code)
			}
		}
		if err := os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
	}

	// A plugin's executables share its config: fly and flyctl are both the flyctl plugin's.
	writeConfig(globalDir, "flyctl", "access_token", "Test API Key", `{"Token": "credential"}`)
	for _, exe := range []string{"fly", "flyctl"} {
		if out, stderr, code := run(workDir, exe, "status"); out != exe+" token=api-key-12345\n" || code != 0 {
			t.Errorf("%s: out=%q stderr=%q code=%d", exe, out, stderr, code)
		}
	}

	// A directory config beats the global one, in subdirectories too.
	writeConfig(filepath.Join(workDir, ".opcli", "plugins"), "github", "personal_access_token", "Test Login", `{"Token": "password"}`)
	if out, stderr, code := run(filepath.Join(workDir, "sub"), "gh", "api"); out != "token=secret123 args=api\n" || code != 7 {
		t.Errorf("gh with directory config: out=%q stderr=%q code=%d", out, stderr, code)
	}

	// A mapping to a field that's gone is an error, not a silent omission.
	writeConfig(globalDir, "github", "personal_access_token", "Test API Key", `{"Token": "nosuchfield"}`)
	if _, stderr, code := run(env.tmpDir, "gh", "api"); code != 1 || !strings.Contains(stderr, "no longer has the field chosen as its Token") {
		t.Errorf("gh with stale mapping: stderr=%q code=%d", stderr, code)
	}

	// Fields labeled the way the plugin expects need no mapping. mysql's
	// credential is provisioned as a temp file passed by flag (appended: that's
	// upstream's provisioner), deleted afterwards.
	writeConfig(globalDir, "mysql", "database_credentials", "Test MySQL", `null`)
	out, stderr, code := run(workDir, "mysql", "-e", "select 1")
	if out != "args=-e select 1 --defaults-file\n[client]\nuser=\"dbuser\"\npassword=\"dbpass\"\n" || code != 0 {
		t.Errorf("mysql: out=%q stderr=%q code=%d", out, stderr, code)
	}
	if _, err := os.Stat(strings.TrimSpace(stderr)); !os.IsNotExist(err) {
		t.Errorf("mysql: temp config %q should be gone after the run: %v", strings.TrimSpace(stderr), err)
	}
}
