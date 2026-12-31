// Package identity owns keys, NodeIDs, human-readable addresses and the
// encrypted on-disk keystore. Issues #3, #4, #5, #6.
//
// The address format is shared with GeekChain so a chat identity can also be
// a wallet. Do not change it without coordinating with that repo.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

var (
	// ErrNilIdentity is returned when an operation is invoked on a nil Identity.
	ErrNilIdentity = errors.New("identity: nil identity")
	// ErrInvalidPublicKey is returned when a public key does not match ed25519.PublicKeySize.
	ErrInvalidPublicKey = errors.New("identity: invalid ed25519 public key length")
	// ErrInvalidPrivateKey is returned when a private key does not match ed25519.PrivateKeySize.
	ErrInvalidPrivateKey = errors.New("identity: invalid ed25519 private key length")
	// ErrInvalidSeed is returned when a seed does not match ed25519.SeedSize.
	ErrInvalidSeed = errors.New("identity: invalid ed25519 seed length")
)

// NodeID is the SHA-256 of an Ed25519 public key. It is the key used in the
// Kademlia routing table (XOR distance, issue #23).
type NodeID [32]byte

// String returns the lowercase hexadecimal representation of the NodeID.
func (id NodeID) String() string {
	return hex.EncodeToString(id[:])
}

// IsZero reports whether the NodeID is the all-zero value.
func (id NodeID) IsZero() bool {
	return id == NodeID{}
}

// Address is the human-readable, checksummed form of a NodeID (issue #4).
type Address string

// Identity is a local user: the long-term signing key plus derived IDs.
type Identity struct {
	Public  ed25519.PublicKey
	Private ed25519.PrivateKey
	ID      NodeID
	Addr    Address
}

// Generate creates a new Identity with a cryptographically random Ed25519 keypair.
func Generate() (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 keypair: %w", err)
	}

	id, err := NodeIDFromPublicKey(pub)
	if err != nil {
		return nil, err
	}

	return &Identity{
		Public:  pub,
		Private: priv,
		ID:      id,
		Addr:    AddressFromNodeID(id),
	}, nil
}

// FromSeed derives a deterministic Identity from a 32-byte Ed25519 seed.
func FromSeed(seed []byte) (*Identity, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidSeed, len(seed), ed25519.SeedSize)
	}

	priv := ed25519.NewKeyFromSeed(seed)
	return FromPrivateKey(priv)
}

// FromPrivateKey constructs an Identity from an existing 64-byte Ed25519 private key.
// It copies the provided key slice so subsequent caller mutations do not affect the Identity.
func FromPrivateKey(priv ed25519.PrivateKey) (*Identity, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidPrivateKey, len(priv), ed25519.PrivateKeySize)
	}

	privCopy := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(privCopy, priv)

	pub, ok := privCopy.Public().(ed25519.PublicKey)
	if !ok {
		return nil, ErrInvalidPublicKey
	}

	id, err := NodeIDFromPublicKey(pub)
	if err != nil {
		return nil, err
	}

	return &Identity{
		Public:  pub,
		Private: privCopy,
		ID:      id,
		Addr:    AddressFromNodeID(id),
	}, nil
}

// NodeIDFromPublicKey computes the SHA-256 NodeID for a 32-byte Ed25519 public key.
func NodeIDFromPublicKey(pub ed25519.PublicKey) (NodeID, error) {
	if len(pub) != ed25519.PublicKeySize {
		return NodeID{}, fmt.Errorf("%w: got %d, want %d", ErrInvalidPublicKey, len(pub), ed25519.PublicKeySize)
	}

	return sha256.Sum256(pub), nil
}

// Sign signs message using the Identity's Ed25519 private key.
func (i *Identity) Sign(message []byte) ([]byte, error) {
	if i == nil {
		return nil, ErrNilIdentity
	}
	if len(i.Private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidPrivateKey, len(i.Private), ed25519.PrivateKeySize)
	}

	return ed25519.Sign(i.Private, message), nil
}

// Verify reports whether sig is a valid Ed25519 signature of message by this Identity.
func (i *Identity) Verify(message, sig []byte) bool {
	if i == nil {
		return false
	}
	return Verify(i.Public, message, sig)
}

// Verify reports whether sig is a valid Ed25519 signature of message under pub.
// It returns false if pub or sig has an invalid length.
func Verify(pub ed25519.PublicKey, message, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, message, sig)
}

// Equal reports whether two Identities represent the same keypair, NodeID, and Address.
func (i *Identity) Equal(other *Identity) bool {
	if i == nil || other == nil {
		return i == other
	}
	return i.ID == other.ID &&
		i.Addr == other.Addr &&
		i.Public.Equal(other.Public) &&
		i.Private.Equal(other.Private)
}
