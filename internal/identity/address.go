package identity

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// AddressVersion is the version prefix for v1 GeekTalk addresses.
const AddressVersion byte = 0x01

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

const addressPayloadSize = 1 + 32

const addressChecksumLen = 4

const addressRawSize = addressPayloadSize + addressChecksumLen

// ErrEmptyAddress is returned when an address string is empty.
var ErrEmptyAddress = errors.New("identity: empty address")

// ErrInvalidAddressChar is returned when an address contains a character outside the Base58 alphabet.
var ErrInvalidAddressChar = errors.New("identity: invalid address character")

// ErrInvalidAddressLength is returned when an address does not decode to 37 bytes.
var ErrInvalidAddressLength = errors.New("identity: invalid address length")

// ErrInvalidAddressVersion is returned when an address has an unsupported version byte.
var ErrInvalidAddressVersion = errors.New("identity: invalid address version")

// ErrInvalidChecksum is returned when an address checksum does not match its payload.
var ErrInvalidChecksum = errors.New("identity: invalid address checksum")

// AddressFromNodeID encodes id as a version-prefixed, checksummed Base58Check address.
func AddressFromNodeID(id NodeID) Address {
	payload := make([]byte, 0, addressPayloadSize)
	payload = append(payload, AddressVersion)
	payload = append(payload, id[:]...)
	raw := make([]byte, 0, addressRawSize)
	raw = append(raw, payload...)
	raw = append(raw, addressChecksum(payload)...)
	return Address(encodeBase58(raw))
}

// ParseAddress validates a checksummed Base58Check address and returns the NodeID it encodes.
func ParseAddress(s string) (NodeID, error) {
	if s == "" {
		return NodeID{}, fmt.Errorf("%w", ErrEmptyAddress)
	}
	for _, c := range s {
		if !strings.ContainsRune(base58Alphabet, c) {
			return NodeID{}, fmt.Errorf("%w: %q", ErrInvalidAddressChar, c)
		}
	}
	raw := decodeBase58(s)
	if len(raw) != addressRawSize {
		return NodeID{}, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidAddressLength, len(raw), addressRawSize)
	}
	payload := raw[:addressPayloadSize]
	checksum := raw[addressPayloadSize:]
	if !bytes.Equal(checksum, addressChecksum(payload)) {
		return NodeID{}, fmt.Errorf("%w", ErrInvalidChecksum)
	}
	if payload[0] != AddressVersion {
		return NodeID{}, fmt.Errorf("%w: got 0x%02x, want 0x%02x", ErrInvalidAddressVersion, payload[0], AddressVersion)
	}
	var id NodeID
	copy(id[:], payload[1:])
	return id, nil
}

// String returns the address as a string.
func (a Address) String() string {
	return string(a)
}

// IsZero reports whether the address is empty.
func (a Address) IsZero() bool {
	return a == ""
}

func addressChecksum(payload []byte) []byte {
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	return second[:addressChecksumLen]
}

func encodeBase58(data []byte) string {
	leadingZeros := 0
	for leadingZeros < len(data) && data[leadingZeros] == 0 {
		leadingZeros++
	}
	value := new(big.Int).SetBytes(data)
	base := big.NewInt(58)
	zero := big.NewInt(0)
	mod := new(big.Int)
	var encoded []byte
	for value.Cmp(zero) > 0 {
		value.DivMod(value, base, mod)
		encoded = append(encoded, base58Alphabet[mod.Int64()])
	}
	for i, j := 0, len(encoded)-1; i < j; i, j = i+1, j-1 {
		encoded[i], encoded[j] = encoded[j], encoded[i]
	}
	return strings.Repeat("1", leadingZeros) + string(encoded)
}

func decodeBase58(s string) []byte {
	leadingOnes := 0
	for leadingOnes < len(s) && s[leadingOnes] == '1' {
		leadingOnes++
	}
	value := big.NewInt(0)
	base := big.NewInt(58)
	for i := 0; i < len(s); i++ {
		index := strings.IndexByte(base58Alphabet, s[i])
		value.Mul(value, base)
		value.Add(value, big.NewInt(int64(index)))
	}
	decoded := value.Bytes()
	result := make([]byte, leadingOnes+len(decoded))
	copy(result[leadingOnes:], decoded)
	return result
}
