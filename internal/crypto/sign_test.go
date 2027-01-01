package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"testing"
)

func newKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	return pub, priv
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv := newKeypair(t)

	messages := map[string][]byte{
		"empty": {},
		"short": []byte("geektalk"),
		"large": bytes.Repeat([]byte("x"), 1<<20),
	}

	for name, msg := range messages {
		t.Run(name, func(t *testing.T) {
			sig, err := Sign(priv, msg)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if len(sig) != SignatureSize {
				t.Fatalf("signature length = %d, want %d", len(sig), SignatureSize)
			}
			if !Verify(pub, msg, sig) {
				t.Fatal("Verify rejected a valid signature")
			}
		})
	}
}

func TestSignDeterministic(t *testing.T) {
	_, priv := newKeypair(t)
	msg := []byte("same message")

	first, err := Sign(priv, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	second, err := Sign(priv, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("Ed25519 signatures of the same message must be identical")
	}
}

func TestSignVerifyPanicSafety(t *testing.T) {
	pub, priv := newKeypair(t)
	msg := []byte("message")

	if _, err := Sign(nil, msg); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("Sign(nil) error = %v, want ErrInvalidPrivateKey", err)
	}
	if _, err := Sign(make([]byte, PrivateKeySize-1), msg); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("Sign(short) error = %v, want ErrInvalidPrivateKey", err)
	}

	sig, err := Sign(priv, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if Verify(nil, msg, sig) {
		t.Fatal("Verify accepted a nil public key")
	}
	if Verify(make([]byte, PublicKeySize-1), msg, sig) {
		t.Fatal("Verify accepted a short public key")
	}
	if Verify(pub, msg, nil) {
		t.Fatal("Verify accepted a nil signature")
	}
	if Verify(pub, msg, sig[:SignatureSize-1]) {
		t.Fatal("Verify accepted a short signature")
	}
	if Verify(pub, []byte("other"), sig) {
		t.Fatal("Verify accepted a signature for a different message")
	}
}

func TestSignWithDomainRoundTrip(t *testing.T) {
	pub, priv := newKeypair(t)
	msg := []byte("hello domain")

	sig, err := SignWithDomain(priv, "chat/v1", msg)
	if err != nil {
		t.Fatalf("SignWithDomain: %v", err)
	}
	if !VerifyWithDomain(pub, "chat/v1", msg, sig) {
		t.Fatal("VerifyWithDomain rejected a valid signature")
	}
	if VerifyWithDomain(pub, "chat/v2", msg, sig) {
		t.Fatal("VerifyWithDomain accepted a signature from another domain")
	}
	if VerifyWithDomain(pub, "", msg, sig) {
		t.Fatal("VerifyWithDomain accepted an empty domain")
	}
	if _, err := SignWithDomain(priv, "", msg); !errors.Is(err, ErrEmptyDomain) {
		t.Fatalf("SignWithDomain(empty domain) error = %v, want ErrEmptyDomain", err)
	}
	if _, err := SignWithDomain(nil, "chat/v1", msg); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("SignWithDomain(nil key) error = %v, want ErrInvalidPrivateKey", err)
	}
}

// TestSignWithDomainAmbiguity proves the length prefix removes the
// concatenation ambiguity between ("ab", "c") and ("a", "bc").
func TestSignWithDomainAmbiguity(t *testing.T) {
	pub, priv := newKeypair(t)

	sig, err := SignWithDomain(priv, "ab", []byte("c"))
	if err != nil {
		t.Fatalf("SignWithDomain: %v", err)
	}
	if VerifyWithDomain(pub, "a", []byte("bc"), sig) {
		t.Fatal("signature for (domain=ab, msg=c) verified under (domain=a, msg=bc)")
	}
	if !VerifyWithDomain(pub, "ab", []byte("c"), sig) {
		t.Fatal("signature did not verify under its own domain and message")
	}
}

func TestSignDetachedRoundTrip(t *testing.T) {
	pub, priv := newKeypair(t)
	msg := []byte("detached payload")

	ds, err := SignDetached(priv, "gossip/v1", msg)
	if err != nil {
		t.Fatalf("SignDetached: %v", err)
	}
	if ds.Version != DetachedSignatureVersion {
		t.Fatalf("version = %d, want %d", ds.Version, DetachedSignatureVersion)
	}
	if ds.Algorithm != SignatureAlgorithm {
		t.Fatalf("algorithm = %q, want %q", ds.Algorithm, SignatureAlgorithm)
	}
	if !bytes.Equal(ds.PublicKey, pub) {
		t.Fatal("detached signature carries a different public key")
	}
	if err := VerifyDetached(ds, "gossip/v1", msg); err != nil {
		t.Fatalf("VerifyDetached: %v", err)
	}
}

func TestSignDetachedDefensiveCopy(t *testing.T) {
	pub, priv := newKeypair(t)
	msg := []byte("payload")

	ds, err := SignDetached(priv, "gossip/v1", msg)
	if err != nil {
		t.Fatalf("SignDetached: %v", err)
	}

	// The struct owns its own slices: mutating them must not reach the signer's
	// key material, and a fresh signature must still verify.
	canonicalSig, err := SignWithDomain(priv, "gossip/v1", msg)
	if err != nil {
		t.Fatalf("SignWithDomain: %v", err)
	}
	if !bytes.Equal(ds.Signature, canonicalSig) {
		t.Fatal("detached signature does not match the canonical domain signature")
	}

	originalPub := append([]byte(nil), ds.PublicKey...)
	for i := range ds.PublicKey {
		ds.PublicKey[i] ^= 0xff
	}
	for i := range ds.Signature {
		ds.Signature[i] ^= 0xff
	}

	if !bytes.Equal(pub, append([]byte(nil), pub...)) {
		t.Fatal("public key changed")
	}
	if !bytes.Equal(originalPub, pub) {
		t.Fatal("mutating the detached public key altered the signer's public key")
	}
	if !VerifyWithDomain(pub, "gossip/v1", msg, canonicalSig) {
		t.Fatal("a valid signature stopped verifying")
	}

	// A tampered copy must fail verification.
	tampered := &DetachedSignature{
		Version:   DetachedSignatureVersion,
		Algorithm: SignatureAlgorithm,
		Domain:    "gossip/v1",
		PublicKey: ds.PublicKey,
		Signature: ds.Signature,
	}
	if err := VerifyDetached(tampered, "gossip/v1", msg); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifyDetached(tampered) error = %v, want ErrInvalidSignature", err)
	}
}

func TestSignDetachedErrors(t *testing.T) {
	_, priv := newKeypair(t)

	if _, err := SignDetached(nil, "gossip/v1", []byte("m")); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("SignDetached(nil key) error = %v, want ErrInvalidPrivateKey", err)
	}
	if _, err := SignDetached(priv, "", []byte("m")); !errors.Is(err, ErrEmptyDomain) {
		t.Fatalf("SignDetached(empty domain) error = %v, want ErrEmptyDomain", err)
	}
}

func TestVerifyDetachedErrors(t *testing.T) {
	pub, priv := newKeypair(t)
	otherPub, _ := newKeypair(t)
	msg := []byte("payload")
	domain := "gossip/v1"

	base := func() *DetachedSignature {
		t.Helper()

		ds, err := SignDetached(priv, domain, msg)
		if err != nil {
			t.Fatalf("SignDetached: %v", err)
		}
		return ds
	}

	tests := []struct {
		name    string
		prepare func() *DetachedSignature
		domain  string
		msg     []byte
		want    error
	}{
		{
			name:    "nil struct",
			prepare: func() *DetachedSignature { return nil },
			domain:  domain,
			msg:     msg,
			want:    ErrInvalidDetachedSignature,
		},
		{
			name: "tampered message",
			prepare: func() *DetachedSignature {
				return base()
			},
			domain: domain,
			msg:    []byte("payload!"),
			want:   ErrInvalidSignature,
		},
		{
			name: "tampered signature",
			prepare: func() *DetachedSignature {
				ds := base()
				ds.Signature[0] ^= 0xff
				return ds
			},
			domain: domain,
			msg:    msg,
			want:   ErrInvalidSignature,
		},
		{
			name: "tampered public key",
			prepare: func() *DetachedSignature {
				ds := base()
				copy(ds.PublicKey, otherPub)
				return ds
			},
			domain: domain,
			msg:    msg,
			want:   ErrInvalidSignature,
		},
		{
			name: "wrong expected domain",
			prepare: func() *DetachedSignature {
				return base()
			},
			domain: "gossip/v2",
			msg:    msg,
			want:   ErrInvalidDetachedSignature,
		},
		{
			name: "empty expected domain",
			prepare: func() *DetachedSignature {
				return base()
			},
			domain: "",
			msg:    msg,
			want:   ErrEmptyDomain,
		},
		{
			name: "wrong algorithm",
			prepare: func() *DetachedSignature {
				ds := base()
				ds.Algorithm = "rsa"
				return ds
			},
			domain: domain,
			msg:    msg,
			want:   ErrInvalidDetachedSignature,
		},
		{
			name: "unsupported version",
			prepare: func() *DetachedSignature {
				ds := base()
				ds.Version = 99
				return ds
			},
			domain: domain,
			msg:    msg,
			want:   ErrUnsupportedSignatureVersion,
		},
		{
			name: "short public key",
			prepare: func() *DetachedSignature {
				ds := base()
				ds.PublicKey = ds.PublicKey[:len(ds.PublicKey)-1]
				return ds
			},
			domain: domain,
			msg:    msg,
			want:   ErrInvalidPublicKey,
		},
		{
			name: "short signature",
			prepare: func() *DetachedSignature {
				ds := base()
				ds.Signature = ds.Signature[:len(ds.Signature)-1]
				return ds
			},
			domain: domain,
			msg:    msg,
			want:   ErrInvalidSignature,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyDetached(tc.prepare(), tc.domain, tc.msg)
			if !errors.Is(err, tc.want) {
				t.Fatalf("VerifyDetached error = %v, want %v", err, tc.want)
			}
		})
	}

	if !Verify(pub, msg, mustSignature(t, priv, msg)) {
		t.Fatal("sanity check failed: valid signature rejected")
	}
}

func mustSignature(t *testing.T, priv ed25519.PrivateKey, msg []byte) []byte {
	t.Helper()

	sig, err := Sign(priv, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return sig
}

func TestMarshalUnmarshalDetached(t *testing.T) {
	_, priv := newKeypair(t)
	msg := []byte("serialize me")

	ds, err := SignDetached(priv, "chain/v1", msg)
	if err != nil {
		t.Fatalf("SignDetached: %v", err)
	}

	encoded, err := MarshalDetached(ds)
	if err != nil {
		t.Fatalf("MarshalDetached: %v", err)
	}

	decoded, err := UnmarshalDetached(encoded)
	if err != nil {
		t.Fatalf("UnmarshalDetached: %v", err)
	}
	if err := VerifyDetached(decoded, "chain/v1", msg); err != nil {
		t.Fatalf("VerifyDetached after round-trip: %v", err)
	}
}

func TestMarshalDetachedErrors(t *testing.T) {
	_, priv := newKeypair(t)

	ds, err := SignDetached(priv, "chain/v1", []byte("m"))
	if err != nil {
		t.Fatalf("SignDetached: %v", err)
	}

	if _, err := MarshalDetached(nil); !errors.Is(err, ErrInvalidDetachedSignature) {
		t.Fatalf("MarshalDetached(nil) error = %v, want ErrInvalidDetachedSignature", err)
	}

	badVersion := *ds
	badVersion.Version = 99
	if _, err := MarshalDetached(&badVersion); !errors.Is(err, ErrUnsupportedSignatureVersion) {
		t.Fatalf("MarshalDetached(bad version) error = %v, want ErrUnsupportedSignatureVersion", err)
	}

	badAlgorithm := *ds
	badAlgorithm.Algorithm = "rsa"
	if _, err := MarshalDetached(&badAlgorithm); !errors.Is(err, ErrInvalidDetachedSignature) {
		t.Fatalf("MarshalDetached(bad algorithm) error = %v, want ErrInvalidDetachedSignature", err)
	}

	emptyDomain := *ds
	emptyDomain.Domain = ""
	if _, err := MarshalDetached(&emptyDomain); !errors.Is(err, ErrInvalidDetachedSignature) {
		t.Fatalf("MarshalDetached(empty domain) error = %v, want ErrInvalidDetachedSignature", err)
	}

	shortKey := *ds
	shortKey.PublicKey = ds.PublicKey[:8]
	if _, err := MarshalDetached(&shortKey); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("MarshalDetached(short key) error = %v, want ErrInvalidPublicKey", err)
	}

	shortSig := *ds
	shortSig.Signature = ds.Signature[:8]
	if _, err := MarshalDetached(&shortSig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("MarshalDetached(short signature) error = %v, want ErrInvalidSignature", err)
	}
}

func TestUnmarshalDetachedErrors(t *testing.T) {
	_, priv := newKeypair(t)

	ds, err := SignDetached(priv, "chain/v1", []byte("m"))
	if err != nil {
		t.Fatalf("SignDetached: %v", err)
	}

	encoded, err := MarshalDetached(ds)
	if err != nil {
		t.Fatalf("MarshalDetached: %v", err)
	}

	tests := []struct {
		name string
		data []byte
		want error
	}{
		{
			name: "malformed json",
			data: []byte("{not json"),
			want: ErrInvalidDetachedSignature,
		},
		{
			name: "empty object",
			data: []byte(`{}`),
			want: ErrUnsupportedSignatureVersion,
		},
		{
			name: "unsupported version",
			data: encodeDetached(t, func(d *DetachedSignature) { d.Version = 99 }),
			want: ErrUnsupportedSignatureVersion,
		},
		{
			name: "wrong algorithm",
			data: encodeDetached(t, func(d *DetachedSignature) { d.Algorithm = "rsa" }),
			want: ErrInvalidDetachedSignature,
		},
		{
			name: "empty domain",
			data: encodeDetached(t, func(d *DetachedSignature) { d.Domain = "" }),
			want: ErrInvalidDetachedSignature,
		},
		{
			name: "short public key",
			data: encodeDetached(t, func(d *DetachedSignature) { d.PublicKey = d.PublicKey[:8] }),
			want: ErrInvalidPublicKey,
		},
		{
			name: "short signature",
			data: encodeDetached(t, func(d *DetachedSignature) { d.Signature = d.Signature[:8] }),
			want: ErrInvalidSignature,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := UnmarshalDetached(tc.data); !errors.Is(err, tc.want) {
				t.Fatalf("UnmarshalDetached error = %v, want %v", err, tc.want)
			}
		})
	}

	if _, err := UnmarshalDetached(encoded); err != nil {
		t.Fatalf("UnmarshalDetached(valid) error = %v", err)
	}
}

// encodeDetached builds a JSON detached signature from a valid one, mutating it
// with edit before encoding.
func encodeDetached(t *testing.T, edit func(*DetachedSignature)) []byte {
	t.Helper()

	_, priv := newKeypair(t)
	ds, err := SignDetached(priv, "chain/v1", []byte("m"))
	if err != nil {
		t.Fatalf("SignDetached: %v", err)
	}
	edit(ds)

	data, err := json.Marshal(ds)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return data
}

func TestSigningConcurrency(t *testing.T) {
	pub, priv := newKeypair(t)
	msg := []byte("concurrent payload")
	domain := "gossip/v1"

	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)

	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()

			sig, err := Sign(priv, msg)
			if err != nil {
				errs <- err
				return
			}
			if !Verify(pub, msg, sig) {
				errs <- errors.New("Verify rejected a concurrent signature")
				return
			}

			domainSig, err := SignWithDomain(priv, domain, msg)
			if err != nil {
				errs <- err
				return
			}
			if !VerifyWithDomain(pub, domain, msg, domainSig) {
				errs <- errors.New("VerifyWithDomain rejected a concurrent signature")
				return
			}

			ds, err := SignDetached(priv, domain, msg)
			if err != nil {
				errs <- err
				return
			}
			if err := VerifyDetached(ds, domain, msg); err != nil {
				errs <- err
				return
			}
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent signing failed: %v", err)
	}
}
