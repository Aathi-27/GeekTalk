package crypto

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	// SignatureSize is the size, in bytes, of an Ed25519 signature.
	SignatureSize = ed25519.SignatureSize
	// PublicKeySize is the size, in bytes, of an Ed25519 public key.
	PublicKeySize = ed25519.PublicKeySize
	// PrivateKeySize is the size, in bytes, of an Ed25519 private key.
	PrivateKeySize = ed25519.PrivateKeySize
	// DetachedSignatureVersion is the wire version of DetachedSignature.
	DetachedSignatureVersion = 1
	// SignatureAlgorithm is the algorithm identifier carried by DetachedSignature.
	SignatureAlgorithm = "ed25519"
)

var (
	// ErrInvalidPrivateKey is returned when a private key does not match ed25519.PrivateKeySize.
	ErrInvalidPrivateKey = errors.New("crypto: invalid ed25519 private key length")
	// ErrInvalidPublicKey is returned when a public key does not match ed25519.PublicKeySize.
	ErrInvalidPublicKey = errors.New("crypto: invalid ed25519 public key length")
	// ErrInvalidSignature is returned when a signature does not match ed25519.SignatureSize
	// or fails verification.
	ErrInvalidSignature = errors.New("crypto: invalid ed25519 signature")
	// ErrEmptyDomain is returned when a domain-separated operation is given an empty domain.
	ErrEmptyDomain = errors.New("crypto: empty signature domain")
	// ErrInvalidDetachedSignature is returned when a detached signature is structurally invalid.
	ErrInvalidDetachedSignature = errors.New("crypto: invalid detached signature")
	// ErrUnsupportedSignatureVersion is returned for a detached signature with an unknown version.
	ErrUnsupportedSignatureVersion = errors.New("crypto: unsupported detached signature version")
)

// Sign returns the Ed25519 signature of msg made with priv.
//
// It reports ErrInvalidPrivateKey instead of panicking when priv is not a valid
// Ed25519 private key.
func Sign(priv ed25519.PrivateKey, msg []byte) ([]byte, error) {
	if len(priv) != PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	return ed25519.Sign(priv, msg), nil
}

// Verify reports whether sig is a valid Ed25519 signature of msg by pub.
//
// It returns false instead of panicking when pub or sig has an invalid length.
func Verify(pub ed25519.PublicKey, msg, sig []byte) bool {
	if len(pub) != PublicKeySize || len(sig) != SignatureSize {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

// domainInput builds the canonical, length-prefixed signing input
// uint32_be(len(domain)) || domain || msg.
//
// Prefixing the domain length keeps signatures from being replayed across
// contexts and removes concatenation ambiguity, where ("ab", "c") and
// ("a", "bc") would otherwise produce the same byte string.
func domainInput(domain string, msg []byte) []byte {
	input := make([]byte, 4+len(domain)+len(msg))
	binary.BigEndian.PutUint32(input[:4], uint32(len(domain)))
	copy(input[4:], domain)
	copy(input[4+len(domain):], msg)
	return input
}

// SignWithDomain signs msg under a domain-separated canonical input.
func SignWithDomain(priv ed25519.PrivateKey, domain string, msg []byte) ([]byte, error) {
	if domain == "" {
		return nil, ErrEmptyDomain
	}
	if len(priv) != PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	return ed25519.Sign(priv, domainInput(domain, msg)), nil
}

// VerifyWithDomain reports whether sig is a valid domain-separated signature of msg by pub.
func VerifyWithDomain(pub ed25519.PublicKey, domain string, msg, sig []byte) bool {
	if domain == "" {
		return false
	}
	if len(pub) != PublicKeySize || len(sig) != SignatureSize {
		return false
	}
	return ed25519.Verify(pub, domainInput(domain, msg), sig)
}

// DetachedSignature is a self-contained, serializable signature that carries
// the public key and the domain it was made under.
type DetachedSignature struct {
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Domain    string `json:"domain"`
	PublicKey []byte `json:"public_key"`
	Signature []byte `json:"signature"`
}

// SignDetached signs msg under domain and returns a DetachedSignature holding a
// defensive copy of the public key and signature.
func SignDetached(priv ed25519.PrivateKey, domain string, msg []byte) (*DetachedSignature, error) {
	if len(priv) != PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	if domain == "" {
		return nil, ErrEmptyDomain
	}

	sig, err := SignWithDomain(priv, domain, msg)
	if err != nil {
		return nil, err
	}

	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != PublicKeySize {
		return nil, ErrInvalidPublicKey
	}

	publicKey := make([]byte, len(pub))
	copy(publicKey, pub)
	signature := make([]byte, len(sig))
	copy(signature, sig)

	return &DetachedSignature{
		Version:   DetachedSignatureVersion,
		Algorithm: SignatureAlgorithm,
		Domain:    domain,
		PublicKey: publicKey,
		Signature: signature,
	}, nil
}

// VerifyDetached checks ds against expectedDomain and msg.
func VerifyDetached(ds *DetachedSignature, expectedDomain string, msg []byte) error {
	if ds == nil {
		return ErrInvalidDetachedSignature
	}
	if ds.Version != DetachedSignatureVersion {
		return ErrUnsupportedSignatureVersion
	}
	if ds.Algorithm != SignatureAlgorithm {
		return ErrInvalidDetachedSignature
	}
	if expectedDomain == "" {
		return ErrEmptyDomain
	}
	if ds.Domain != expectedDomain {
		return ErrInvalidDetachedSignature
	}
	if len(ds.PublicKey) != PublicKeySize {
		return ErrInvalidPublicKey
	}
	if len(ds.Signature) != SignatureSize {
		return ErrInvalidSignature
	}
	if !VerifyWithDomain(ds.PublicKey, expectedDomain, msg, ds.Signature) {
		return ErrInvalidSignature
	}
	return nil
}

// validateDetached checks the structure of ds without verifying any signature.
func validateDetached(ds *DetachedSignature) error {
	if ds == nil {
		return ErrInvalidDetachedSignature
	}
	if ds.Version != DetachedSignatureVersion {
		return ErrUnsupportedSignatureVersion
	}
	if ds.Algorithm != SignatureAlgorithm {
		return ErrInvalidDetachedSignature
	}
	if ds.Domain == "" {
		return ErrInvalidDetachedSignature
	}
	if len(ds.PublicKey) != PublicKeySize {
		return ErrInvalidPublicKey
	}
	if len(ds.Signature) != SignatureSize {
		return ErrInvalidSignature
	}
	return nil
}

// MarshalDetached validates ds and encodes it as JSON.
func MarshalDetached(ds *DetachedSignature) ([]byte, error) {
	if err := validateDetached(ds); err != nil {
		return nil, err
	}

	data, err := json.Marshal(ds)
	if err != nil {
		return nil, fmt.Errorf("marshal detached signature: %w", err)
	}
	return data, nil
}

// UnmarshalDetached decodes and validates a JSON-encoded DetachedSignature.
func UnmarshalDetached(data []byte) (*DetachedSignature, error) {
	var ds DetachedSignature
	if err := json.Unmarshal(data, &ds); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDetachedSignature, err)
	}
	if err := validateDetached(&ds); err != nil {
		return nil, err
	}
	return &ds, nil
}
