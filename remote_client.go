package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
)

// remoteMode is whether opcli asks the remote daemon for secrets (see
// remote_serve.go) instead of reading the 1Password database itself. It is
// for a Mac that doesn't hold the keys, whose secrets are approved on, and
// decrypted by, a phone.
func remoteMode() bool { return os.Getenv("OPCLI_REMOTE") == "1" }

var errRemoteUnsupported = errors.New("not available in remote mode (OPCLI_REMOTE=1) yet: only read, inject, run and ssh-sign are")

// authorizeRemote has the daemon get the refs: from approvals it holds for
// this agent session or terminal tab, or else from the phone. It keeps the
// values for resolveRef.
func (aks *AccountKeychains) authorizeRemote(command string, uris []string) error {
	ar := &agentRequest{
		Command:     command,
		Refs:        uris,
		AutoAccount: os.Getenv("OPCLI_AUTO_ACCOUNT") != "",
	}
	if sc, err := currentScope(); err == nil {
		ar.Invoker = describeInvokingCommand(sc.pid)
	}
	resp, err := askRemoteDaemon(ar)
	if err != nil {
		return err
	}
	if resp.Error != "" {
		return fmt.Errorf("remote daemon: %s", resp.Error)
	}
	if resp.Refused != "" {
		return fmt.Errorf("%w: %s", ErrAuthRefused, resp.Refused)
	}
	aks.remoteValues, aks.remoteErrors = resp.Values, resp.Errors
	aks.authorized = true
	return nil
}

func (aks *AccountKeychains) resolveRemote(uri string) (string, error) {
	if v, ok := aks.remoteValues[uri]; ok {
		return v, nil
	}
	if e, ok := aks.remoteErrors[uri]; ok {
		return "", errors.New(e)
	}
	return "", fmt.Errorf("the phone sent no value for %s", uri)
}

func askRemoteDaemon(ar *agentRequest) (*agentResponse, error) {
	sock, err := remoteSocketPath()
	if err != nil {
		return nil, err
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, fmt.Errorf("the remote daemon isn't running (start it with `opcli remote serve`): %w", err)
	}
	defer conn.Close()
	// The daemon stops waiting for the phone if this end closes, so it
	// stays open until the answer comes.
	if err := json.NewEncoder(conn).Encode(ar); err != nil {
		return nil, err
	}
	var resp agentResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, fmt.Errorf("reading the remote daemon's answer: %w", err)
	}
	return &resp, nil
}
