package identity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
)

func TestGenerate(t *testing.T) {
	id1, err := Generate()
	if err != nil {
		t.Fatalf("Generate() unexpected error: %v", err)
	}
	if id1 == nil {
		t.Fatal("Generate() returned nil identity")
	}
	if len(id1.Public) != ed25519.PublicKeySize {
		t.Errorf("Public key length = %d, want %d", len(id1.Public), ed25519.PublicKeySize)
	}
	if len(id1.Private) != ed25519.PrivateKeySize {
		t.Errorf("Private key length = %d, want %d", len(id1.Private), ed25519.PrivateKeySize)
	}
	if id1.ID.IsZero() {
		t.Error("ID should not be zero")
	}

	wantID := sha256.Sum256(id1.Public)
	if id1.ID != wantID {
		t.Errorf("ID = %x, want %x", id1.ID, wantID)
	}

	id2, err := Generate()
	if err != nil {
		t.Fatalf("second Generate() unexpected error: %v", err)
	}
	if id1.Equal(id2) {
		t.Error("two generated identities should not be equal")
	}
	if id1.ID == id2.ID {
		t.Error("two generated identities should have distinct NodeIDs")
	}
}

func TestFromSeed(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}

	id1, err := FromSeed(seed)
	if err != nil {
		t.Fatalf("FromSeed() unexpected error: %v", err)
	}
	id2, err := FromSeed(seed)
	if err != nil {
		t.Fatalf("second FromSeed() unexpected error: %v", err)
	}

	if !id1.Equal(id2) {
		t.Error("FromSeed() should be deterministic for the same seed")
	}

	tests := []struct {
		name string
		seed []byte
	}{
		{name: "nil seed", seed: nil},
		{name: "empty seed", seed: []byte{}},
		{name: "short seed", seed: make([]byte, ed25519.SeedSize-1)},
		{name: "long seed", seed: make([]byte, ed25519.SeedSize+1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := FromSeed(tt.seed)
			if !errors.Is(err, ErrInvalidSeed) {
				t.Errorf("FromSeed() error = %v, want %v", err, ErrInvalidSeed)
			}
		})
	}
}

func TestFromPrivateKey(t *testing.T) {
	orig, err := Generate()
	if err != nil {
		t.Fatalf("Generate() unexpected error: %v", err)
	}

	privCopy := make(ed25519.PrivateKey, len(orig.Private))
	copy(privCopy, orig.Private)

	restored, err := FromPrivateKey(privCopy)
	if err != nil {
		t.Fatalf("FromPrivateKey() unexpected error: %v", err)
	}
	if !orig.Equal(restored) {
		t.Error("FromPrivateKey() did not reproduce original Identity")
	}

	// Mutating the caller's slice must not affect the restored Identity.
	for i := range privCopy {
		privCopy[i] ^= 0xff
	}
	if !orig.Equal(restored) {
		t.Error("mutating input private key slice affected restored Identity")
	}

	tests := []struct {
		name string
		priv ed25519.PrivateKey
	}{
		{name: "nil key", priv: nil},
		{name: "empty key", priv: ed25519.PrivateKey{}},
		{name: "short key", priv: make(ed25519.PrivateKey, ed25519.PrivateKeySize-1)},
		{name: "long key", priv: make(ed25519.PrivateKey, ed25519.PrivateKeySize+1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := FromPrivateKey(tt.priv)
			if !errors.Is(err, ErrInvalidPrivateKey) {
				t.Errorf("FromPrivateKey() error = %v, want %v", err, ErrInvalidPrivateKey)
			}
		})
	}
}

func TestNodeID(t *testing.T) {
	var zero NodeID
	if !zero.IsZero() {
		t.Error("zero NodeID.IsZero() = false, want true")
	}

	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate() unexpected error: %v", err)
	}
	if id.ID.IsZero() {
		t.Error("generated NodeID.IsZero() = true, want false")
	}
	if got, want := id.ID.String(), hex.EncodeToString(id.ID[:]); got != want {
		t.Errorf("NodeID.String() = %q, want %q", got, want)
	}

	tests := []struct {
		name string
		pub  ed25519.PublicKey
	}{
		{name: "nil public key", pub: nil},
		{name: "empty public key", pub: ed25519.PublicKey{}},
		{name: "short public key", pub: make(ed25519.PublicKey, ed25519.PublicKeySize-1)},
		{name: "long public key", pub: make(ed25519.PublicKey, ed25519.PublicKeySize+1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NodeIDFromPublicKey(tt.pub)
			if !errors.Is(err, ErrInvalidPublicKey) {
				t.Errorf("NodeIDFromPublicKey() error = %v, want %v", err, ErrInvalidPublicKey)
			}
		})
	}
}

func TestSignAndVerify(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate() unexpected error: %v", err)
	}
	other, err := Generate()
	if err != nil {
		t.Fatalf("Generate() unexpected error: %v", err)
	}

	msg := []byte("hello geektalk")
	sig, err := id.Sign(msg)
	if err != nil {
		t.Fatalf("Sign() unexpected error: %v", err)
	}

	if !id.Verify(msg, sig) {
		t.Error("Identity.Verify() = false for valid signature")
	}
	if !Verify(id.Public, msg, sig) {
		t.Error("Verify() = false for valid signature")
	}
	if id.Verify([]byte("tampered"), sig) {
		t.Error("Identity.Verify() = true for tampered message")
	}
	if other.Verify(msg, sig) {
		t.Error("other.Verify() = true for wrong identity")
	}
	if Verify(nil, msg, sig) {
		t.Error("Verify() = true for nil public key")
	}
	if Verify(id.Public, msg, []byte("short")) {
		t.Error("Verify() = true for invalid signature length")
	}

	// Nil and invalid-key edge cases.
	var nilID *Identity
	if _, err := nilID.Sign(msg); !errors.Is(err, ErrNilIdentity) {
		t.Errorf("nil Identity.Sign() error = %v, want %v", err, ErrNilIdentity)
	}
	if nilID.Verify(msg, sig) {
		t.Error("nil Identity.Verify() = true, want false")
	}

	badID := &Identity{Private: ed25519.PrivateKey{1, 2, 3}}
	if _, err := badID.Sign(msg); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Errorf("bad Identity.Sign() error = %v, want %v", err, ErrInvalidPrivateKey)
	}
}

func TestIdentityEqual(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate() unexpected error: %v", err)
	}

	var nilA, nilB *Identity
	if !nilA.Equal(nilB) {
		t.Error("nil.Equal(nil) = false, want true")
	}
	if nilA.Equal(id) || id.Equal(nilA) {
		t.Error("nil.Equal(non-nil) = true, want false")
	}
	if !id.Equal(id) {
		t.Error("id.Equal(id) = false, want true")
	}
}

func TestConcurrentGenerateAndSign(t *testing.T) {
	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)

	for range workers {
		go func() {
			defer wg.Done()
			id, err := Generate()
			if err != nil {
				t.Errorf("Generate() error: %v", err)
				return
			}
			msg := []byte("concurrent message")
			sig, err := id.Sign(msg)
			if err != nil {
				t.Errorf("Sign() error: %v", err)
				return
			}
			if !id.Verify(msg, sig) {
				t.Error("Verify() failed for concurrent signature")
			}
		}()
	}

	wg.Wait()
}
