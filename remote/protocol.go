package remote

import (
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// The protocol between a Mac that wants secrets (the "requester") and the
// phone that has them:
//
//  1. The requester makes an HPKE key pair for this request alone, and sends
//     a Request, signed with its long-term identity key, which the phone
//     pinned when the two were paired. The signature keeps anything else on
//     the network from putting requests in front of you.
//  2. The phone shows the request. If you approve, it resolves the refs in
//     its snapshot and seals a Reply to the request's key: HPKE with ML-KEM
//     768 + X25519, so a recorded reply stays secret even from a future
//     quantum computer. The seal binds the reply to the exact request (its
//     hash is the HPKE info), and the phone signs the sealed reply with its
//     own identity key, which the requester pinned.
//
// So a reply can only be read by the process that made the request, and the
// requester can tell a reply from the phone from anything else's.

// Request is what the requester asks the phone for. Everything in it is
// shown to you before you approve: it is the requester's account of itself,
// so it can only be as honest as the requester.
type Request struct {
	ID      string    `json:"id"`
	Created time.Time `json:"created"`
	Host    string    `json:"host"` // the requester's hostname

	Command string   `json:"command"` // read, inject, run, ...
	Refs    []string `json:"refs"`
	// AutoAccount is OPCLI_AUTO_ACCOUNT: a ref that names no account is
	// looked for in every account, by vault name.
	AutoAccount bool `json:"auto_account,omitempty"`

	Scope   Scope  `json:"scope"`
	Invoker string `json:"invoker,omitempty"` // the command line that ran opcli

	ReplyKey []byte `json:"reply_key"` // HPKE public key, for this request only
}

// Scope is who the approval would be for: one run of a coding agent, or one
// terminal tab (see opcli's session.go).
type Scope struct {
	Agent   string    `json:"agent,omitempty"` // "claude", "codex", or "" for a terminal tab
	Title   string    `json:"title"`           // e.g. the Claude Code session's title
	Started time.Time `json:"started"`
}

// Reply is the phone's answer. Values are only there if Approved.
type Reply struct {
	RequestID string            `json:"request_id"`
	Approved  bool              `json:"approved"`
	Values    map[string]string `json:"values,omitempty"` // by ref, as the request had it
	Errors    map[string]string `json:"errors,omitempty"` // by ref: why it couldn't be read
}

// SignedRequest and SealedReply are what travel between the two.
type SignedRequest struct {
	Request   []byte `json:"request"` // Request, as JSON
	Signature []byte `json:"signature"`
}

type SealedReply struct {
	RequestID  string `json:"request_id"`
	Ciphertext []byte `json:"ciphertext"` // HPKE-sealed Reply
	Signature  []byte `json:"signature"`  // by the phone, over the request hash and Ciphertext
}

const (
	requestContext = "opcli remote request v1\x00"
	replyContext   = "opcli remote reply v1\x00"
)

// kem, kdf and aead are the HPKE suite of replies.
var (
	kem  = hpke.MLKEM768X25519()
	kdf  = hpke.HKDFSHA256()
	aead = hpke.ChaCha20Poly1305()
)

// requestHash identifies a signed request exactly: the reply is bound to it.
func (sr *SignedRequest) hash() []byte {
	h := sha256.New()
	h.Write([]byte(requestContext))
	h.Write(sr.Request)
	h.Write(sr.Signature)
	return h.Sum(nil)
}

// PendingRequest is a request that the requester has sent and is waiting on.
// It holds the private half of the request's reply key, so it must stay in
// the process that made it.
type PendingRequest struct {
	Request
	Signed   SignedRequest
	replyKey hpke.PrivateKey
}

// NewRequest makes and signs a request. Fill in everything but ID, Created
// and ReplyKey, which it sets.
func NewRequest(r Request, identity ed25519.PrivateKey) (*PendingRequest, error) {
	id := make([]byte, 16)
	rand.Read(id)
	r.ID = hex.EncodeToString(id)
	r.Created = time.Now().UTC()

	replyKey, err := kem.GenerateKey()
	if err != nil {
		return nil, err
	}
	r.ReplyKey = replyKey.PublicKey().Bytes()

	body, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return &PendingRequest{
		Request: r,
		Signed: SignedRequest{
			Request:   body,
			Signature: ed25519.Sign(identity, append([]byte(requestContext), body...)),
		},
		replyKey: replyKey,
	}, nil
}

// OpenReply checks that a sealed reply comes from the phone and answers this
// request, and decrypts it.
func (p *PendingRequest) OpenReply(sealed *SealedReply, phone ed25519.PublicKey) (*Reply, error) {
	if sealed.RequestID != p.ID {
		return nil, fmt.Errorf("reply is to request %s, not %s", sealed.RequestID, p.ID)
	}
	if !ed25519.Verify(phone, replySigned(p.Signed.hash(), sealed.Ciphertext), sealed.Signature) {
		return nil, errors.New("reply is not signed by the paired phone")
	}
	body, err := hpke.Open(p.replyKey, kdf, aead, p.Signed.hash(), sealed.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("opening reply: %w", err)
	}
	var reply Reply
	if err := json.Unmarshal(body, &reply); err != nil {
		return nil, err
	}
	if reply.RequestID != p.ID {
		return nil, errors.New("reply's contents are for another request")
	}
	return &reply, nil
}

func replySigned(requestHash, ciphertext []byte) []byte {
	b := append([]byte(replyContext), requestHash...)
	return append(b, ciphertext...)
}

// MaxRequestAge is how old a request the phone will still answer. A request
// waits for you, so this is generous; it only keeps old ones from coming back.
const MaxRequestAge = 10 * time.Minute

// OpenRequest checks that a request comes from the paired requester and is
// fresh, and decodes it.
func OpenRequest(sr *SignedRequest, requester ed25519.PublicKey, now time.Time) (*Request, error) {
	if !ed25519.Verify(requester, append([]byte(requestContext), sr.Request...), sr.Signature) {
		return nil, errors.New("request is not signed by the paired Mac")
	}
	var r Request
	if err := json.Unmarshal(sr.Request, &r); err != nil {
		return nil, err
	}
	if age := now.Sub(r.Created); age > MaxRequestAge || age < -time.Minute {
		return nil, fmt.Errorf("request is from %s, too long ago to answer", r.Created.Local().Format(time.Kitchen))
	}
	return &r, nil
}

// SealReply encrypts a reply to the request's key and signs it as the phone.
func SealReply(sr *SignedRequest, r *Request, reply *Reply, identity ed25519.PrivateKey) (*SealedReply, error) {
	pub, err := kem.NewPublicKey(r.ReplyKey)
	if err != nil {
		return nil, fmt.Errorf("request's reply key: %w", err)
	}
	body, err := json.Marshal(reply)
	if err != nil {
		return nil, err
	}
	ct, err := hpke.Seal(pub, kdf, aead, sr.hash(), body)
	if err != nil {
		return nil, err
	}
	return &SealedReply{
		RequestID:  r.ID,
		Ciphertext: ct,
		Signature:  ed25519.Sign(identity, replySigned(sr.hash(), ct)),
	}, nil
}
