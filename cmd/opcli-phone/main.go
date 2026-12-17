// opcli-phone stands in for the phone app of opcli's remote approval (see
// package remote), until there is one: it holds the keys and a snapshot,
// shows each request from the paired Mac in the terminal, and answers it.
//
// It is for trying the protocol, against test data. Run against real data it
// would put your keys on whatever machine runs it, which is the very thing
// remote approval is there to avoid.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"strings"
	"time"

	"opcli/remote"
)

func main() {
	requester := flag.String("requester", "", "URL of the Mac's daemon, e.g. http://mac-mini:7577")
	requesterKey := flag.String("requester-key", "", "file with the Mac's requester public key (base64)")
	snapshot := flag.String("snapshot", "", "signed snapshot file")
	exporterKey := flag.String("exporter-key", "", "file with the exporting Mac's public key (base64)")
	keys := flag.String("keys", "", `file with the accounts' primary symmetric keys: {"<account UUID>": "<base64>"}`)
	identity := flag.String("identity", "phone.key", "this phone's identity key (made if missing)")
	defaultAccount := flag.String("default-account", "", "UUID of the account for refs that name none")
	initOnly := flag.Bool("init", false, "only make the identity key (and its .pub), then exit")
	flag.Parse()
	if *initOnly {
		_, err := loadOrCreateKey(*identity)
		check(err)
		check(writePub(*identity))
		return
	}
	if *requester == "" || *requesterKey == "" || *snapshot == "" || *exporterKey == "" || *keys == "" {
		flag.Usage()
		os.Exit(2)
	}

	id, err := loadOrCreateKey(*identity)
	check(err)
	check(writePub(*identity))
	fmt.Printf("This phone's key, for the Mac's --phone-key, is in %s.pub\n", *identity)

	reqPub, err := readPublicKey(*requesterKey)
	check(err)
	expPub, err := readPublicKey(*exporterKey)
	check(err)
	data, err := os.ReadFile(*snapshot)
	check(err)
	snap, err := remote.OpenSnapshot(data, expPub)
	check(err)
	var accountKeys map[string][]byte
	data, err = os.ReadFile(*keys)
	check(err)
	check(json.Unmarshal(data, &accountKeys))
	fmt.Printf("Snapshot from %s, made %s ago.\n", snap.Exporter, time.Since(snap.Created).Round(time.Second))

	phone := &remote.Phone{
		Identity:       id,
		Requester:      reqPub,
		Snapshot:       snap,
		Keys:           accountKeys,
		DefaultAccount: *defaultAccount,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	in := bufio.NewReader(os.Stdin)
	err = phone.Serve(ctx, &remote.RequesterClient{URL: *requester}, func(r *remote.Request) bool {
		fmt.Println()
		fmt.Println(describe(r))
		fmt.Print("Approve? [y/N] ")
		line, _ := in.ReadString('\n')
		return strings.EqualFold(strings.TrimSpace(line), "y")
	}, log.Printf)
	if err != nil && !errors.Is(err, context.Canceled) {
		check(err)
	}
}

// describe is the prompt: what is asked for, and who for.
func describe(r *remote.Request) string {
	var b strings.Builder
	who := "Terminal tab"
	switch r.Scope.Agent {
	case "claude":
		who = "✻ Claude Code"
	case "codex":
		who = "Codex"
	}
	fmt.Fprintf(&b, "%s on %s wants to %s:\n", who, r.Host, r.Command)
	for _, ref := range r.Refs {
		fmt.Fprintf(&b, "    %s\n", ref)
	}
	fmt.Fprintf(&b, "  for %s · started %s ago", r.Scope.Title, ago(r.Scope.Started))
	if r.Invoker != "" {
		fmt.Fprintf(&b, "\n  running %s", r.Invoker)
	}
	return b.String()
}

// ago says how long ago t was, roughly, as opcli's Touch ID prompt does.
func ago(t time.Time) string {
	switch d := time.Since(t); {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

func loadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		seed := make([]byte, ed25519.SeedSize)
		rand.Read(seed)
		if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0600); err != nil {
			return nil, err
		}
		return ed25519.NewKeyFromSeed(seed), nil
	} else if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a key", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// writePub writes the public half of the identity key next to it.
func writePub(identity string) error {
	id, err := loadOrCreateKey(identity)
	if err != nil {
		return err
	}
	pub := base64.StdEncoding.EncodeToString(id.Public().(ed25519.PublicKey))
	return os.WriteFile(identity+".pub", []byte(pub+"\n"), 0644)
}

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

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "opcli-phone:", err)
		os.Exit(1)
	}
}
