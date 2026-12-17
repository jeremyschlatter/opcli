package vault

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"math/big"
)

// ParseRSAPrivateKey parses a JWK JSON into an RSA private key
func ParseRSAPrivateKey(jwkJSON []byte) (*rsa.PrivateKey, error) {
	var jwk JWK
	if err := json.Unmarshal(jwkJSON, &jwk); err != nil {
		return nil, fmt.Errorf("failed to parse JWK: %w", err)
	}

	if jwk.Kty != "RSA" {
		return nil, fmt.Errorf("expected RSA key, got %s", jwk.Kty)
	}

	var parts [5][]byte
	for i, f := range []struct{ name, value string }{
		{"N", jwk.N}, {"E", jwk.E}, {"D", jwk.D}, {"P", jwk.P}, {"Q", jwk.Q},
	} {
		b, err := Base64URLDecode(f.value)
		if err != nil {
			return nil, fmt.Errorf("failed to decode %s: %w", f.name, err)
		}
		parts[i] = b
	}
	n, e, d, p, q := parts[0], parts[1], parts[2], parts[3], parts[4]

	key := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: new(big.Int).SetBytes(n),
			E: int(new(big.Int).SetBytes(e).Int64()),
		},
		D: new(big.Int).SetBytes(d),
		Primes: []*big.Int{
			new(big.Int).SetBytes(p),
			new(big.Int).SetBytes(q),
		},
	}

	// Precompute values
	key.Precompute()

	return key, nil
}

// RSADecryptOAEP decrypts data using RSA-OAEP with SHA1 (standard default)
func RSADecryptOAEP(key *rsa.PrivateKey, ciphertext []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha1.New(), rand.Reader, key, ciphertext, nil)
}
