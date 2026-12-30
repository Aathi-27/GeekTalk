package identity

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func sequentialNodeID() NodeID {
	var id NodeID
	for i := range id {
		id[i] = byte(i + 1)
	}
	return id
}

func filledNodeID(value byte) NodeID {
	var id NodeID
	for i := range id {
		id[i] = value
	}
	return id
}

func TestAddressRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		id   NodeID
	}{
		{name: "all zero", id: NodeID{}},
		{name: "sequential", id: sequentialNodeID()},
		{name: "all ones", id: filledNodeID(0xff)},
		{name: "arbitrary", id: filledNodeID(0x42)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			address := AddressFromNodeID(tt.id)
			if address.IsZero() {
				t.Fatal("AddressFromNodeID returned an empty address")
			}
			decoded, err := ParseAddress(address.String())
			if err != nil {
				t.Fatalf("ParseAddress(%q) returned error: %v", address, err)
			}
			if decoded != tt.id {
				t.Fatalf("round trip mismatch: got %x, want %x", decoded, tt.id)
			}
		})
	}
}

func TestAddressDeterminism(t *testing.T) {
	first := AddressFromNodeID(sequentialNodeID())
	second := AddressFromNodeID(sequentialNodeID())
	if first != second {
		t.Fatalf("same NodeID produced different addresses: %q and %q", first, second)
	}
	other := AddressFromNodeID(filledNodeID(0x42))
	if first == other {
		t.Fatalf("distinct NodeIDs produced the same address: %q", first)
	}
}

func TestAddressStringAndIsZero(t *testing.T) {
	var empty Address
	if !empty.IsZero() {
		t.Fatal("empty Address should report IsZero")
	}
	if empty.String() != "" {
		t.Fatalf("empty Address String() = %q, want empty", empty.String())
	}
	address := AddressFromNodeID(sequentialNodeID())
	if address.IsZero() {
		t.Fatal("populated Address should not report IsZero")
	}
	if address.String() != string(address) {
		t.Fatalf("String() = %q, want %q", address.String(), string(address))
	}
}

func TestIdentityConstructorsPopulateAddress(t *testing.T) {
	generated, err := Generate()
	if err != nil {
		t.Fatalf("Generate() returned error: %v", err)
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	seeded, err := FromSeed(seed)
	if err != nil {
		t.Fatalf("FromSeed() returned error: %v", err)
	}
	fromPrivate, err := FromPrivateKey(generated.Private)
	if err != nil {
		t.Fatalf("FromPrivateKey() returned error: %v", err)
	}
	identities := map[string]*Identity{
		"Generate":       generated,
		"FromSeed":       seeded,
		"FromPrivateKey": fromPrivate,
	}
	for name, id := range identities {
		t.Run(name, func(t *testing.T) {
			if id.Addr.IsZero() {
				t.Fatal("Addr is empty")
			}
			decoded, err := ParseAddress(id.Addr.String())
			if err != nil {
				t.Fatalf("ParseAddress(%q) returned error: %v", id.Addr, err)
			}
			if decoded != id.ID {
				t.Fatalf("Addr decodes to %x, want ID %x", decoded, id.ID)
			}
		})
	}
}

func TestBase58LeadingZeroPreservation(t *testing.T) {
	data := []byte{0, 0, 1, 2, 3}
	encoded := encodeBase58(data)
	if len(encoded) < 2 || encoded[:2] != "11" {
		t.Fatalf("encodeBase58(%v) = %q, want two leading '1' characters", data, encoded)
	}
	if decoded := decodeBase58(encoded); !bytes.Equal(decoded, data) {
		t.Fatalf("decodeBase58(%q) = %v, want %v", encoded, decoded, data)
	}
	zeros := []byte{0, 0, 0}
	if encoded := encodeBase58(zeros); encoded != "111" {
		t.Fatalf("encodeBase58(%v) = %q, want %q", zeros, encoded, "111")
	}
	if decoded := decodeBase58("111"); !bytes.Equal(decoded, zeros) {
		t.Fatalf("decodeBase58(%q) = %v, want %v", "111", decoded, zeros)
	}
}

func TestParseAddressErrors(t *testing.T) {
	valid := AddressFromNodeID(sequentialNodeID()).String()
	replacement := byte('2')
	if valid[len(valid)-1] == replacement {
		replacement = '3'
	}
	typo := valid[:len(valid)-1] + string(replacement)
	short := encodeBase58(bytes.Repeat([]byte{1}, addressRawSize-1))
	long := encodeBase58(bytes.Repeat([]byte{1}, addressRawSize+1))
	wrongVersionPayload := make([]byte, 0, addressPayloadSize)
	wrongVersionPayload = append(wrongVersionPayload, 0x02)
	id := sequentialNodeID()
	wrongVersionPayload = append(wrongVersionPayload, id[:]...)
	wrongVersionRaw := make([]byte, 0, addressRawSize)
	wrongVersionRaw = append(wrongVersionRaw, wrongVersionPayload...)
	wrongVersionRaw = append(wrongVersionRaw, addressChecksum(wrongVersionPayload)...)
	wrongVersion := encodeBase58(wrongVersionRaw)
	tests := []struct {
		name    string
		input   string
		wantErr error
	}{
		{name: "empty", input: "", wantErr: ErrEmptyAddress},
		{name: "zero character", input: valid + "0", wantErr: ErrInvalidAddressChar},
		{name: "capital O", input: valid + "O", wantErr: ErrInvalidAddressChar},
		{name: "capital I", input: valid + "I", wantErr: ErrInvalidAddressChar},
		{name: "lowercase l", input: valid + "l", wantErr: ErrInvalidAddressChar},
		{name: "space", input: "abc def", wantErr: ErrInvalidAddressChar},
		{name: "symbol", input: "abc!", wantErr: ErrInvalidAddressChar},
		{name: "too short", input: short, wantErr: ErrInvalidAddressLength},
		{name: "too long", input: long, wantErr: ErrInvalidAddressLength},
		{name: "typo", input: typo, wantErr: ErrInvalidChecksum},
		{name: "wrong version", input: wrongVersion, wantErr: ErrInvalidAddressVersion},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseAddress(tt.input)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ParseAddress(%q) error = %v, want errors.Is(..., %v)", tt.input, err, tt.wantErr)
			}
		})
	}
}

func TestAddressConcurrentSafety(t *testing.T) {
	const goroutines = 32
	const iterations = 50
	var wg sync.WaitGroup
	errs := make(chan error, goroutines*iterations)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(value byte) {
			defer wg.Done()
			id := filledNodeID(value)
			for i := 0; i < iterations; i++ {
				address := AddressFromNodeID(id)
				decoded, err := ParseAddress(address.String())
				if err != nil {
					errs <- err
					return
				}
				if decoded != id {
					errs <- errors.New("concurrent round trip mismatch")
					return
				}
			}
		}(byte(g + 1))
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
