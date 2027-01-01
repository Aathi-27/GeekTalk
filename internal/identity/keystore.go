package identity

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	// KeystoreVersion is the current encrypted keystore file format version.
	KeystoreVersion = 1
	// KeystoreFilename is the default filename for the encrypted identity keystore.
	KeystoreFilename = "identity.keystore.json"

	keystoreKDF          = "argon2id"
	keystoreCipher       = "aes-256-gcm"
	keystoreSaltLen      = 16
	keystoreNonceLen     = 12
	keystoreKeyLen       = 32
	defaultArgon2Time    = uint32(1)
	defaultArgon2Memory  = uint32(64 * 1024)
	defaultArgon2Threads = uint8(4)
	keystoreDirPerm      = 0o700
	keystoreFilePerm     = 0o600
)

var (
	// ErrEmptyPassphrase is returned when saving or loading a keystore with an empty passphrase.
	ErrEmptyPassphrase = errors.New("identity: empty passphrase")
	// ErrInvalidKeystore is returned when a keystore file or input is malformed or fails validation.
	ErrInvalidKeystore = errors.New("identity: invalid keystore")
	// ErrUnsupportedKeystoreVersion is returned when a keystore file uses an unsupported version.
	ErrUnsupportedKeystoreVersion = errors.New("identity: unsupported keystore version")
	// ErrWrongPassphrase is returned when decryption or authentication fails for a keystore.
	ErrWrongPassphrase = errors.New("identity: wrong passphrase")
)

type argon2Params struct {
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
	Salt    string `json:"salt"`
}

type keystoreFile struct {
	Version    int          `json:"version"`
	Address    string       `json:"address"`
	KDF        string       `json:"kdf"`
	KDFParams  argon2Params `json:"kdf_params"`
	Cipher     string       `json:"cipher"`
	Nonce      string       `json:"nonce"`
	Ciphertext string       `json:"ciphertext"`
}

// DefaultKeystorePath returns the default keystore path within dataDir.
func DefaultKeystorePath(dataDir string) string {
	return filepath.Join(dataDir, KeystoreFilename)
}

// SaveKeystore encrypts id's Ed25519 seed using Argon2id and AES-256-GCM and
// atomically writes the versioned JSON keystore to path with 0600 permissions.
func SaveKeystore(path string, id *Identity, passphrase string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidKeystore)
	}
	if id == nil {
		return ErrNilIdentity
	}
	if len(id.Private) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: got %d, want %d", ErrInvalidPrivateKey, len(id.Private), ed25519.PrivateKeySize)
	}
	if id.Addr.IsZero() {
		return fmt.Errorf("%w: empty address", ErrInvalidKeystore)
	}
	if passphrase == "" {
		return ErrEmptyPassphrase
	}

	seed := make([]byte, ed25519.SeedSize)
	copy(seed, id.Private.Seed())
	defer clear(seed)

	salt := make([]byte, keystoreSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return fmt.Errorf("generate keystore salt: %w", err)
	}

	passBytes := []byte(passphrase)
	defer clear(passBytes)

	key := argon2.IDKey(passBytes, salt, defaultArgon2Time, defaultArgon2Memory, defaultArgon2Threads, keystoreKeyLen)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("create aes-gcm: %w", err)
	}

	nonce := make([]byte, keystoreNonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("generate keystore nonce: %w", err)
	}

	addr := id.Addr.String()
	aad := keystoreAAD(KeystoreVersion, addr)
	ciphertext := gcm.Seal(nil, nonce, seed, aad)

	ks := keystoreFile{
		Version: KeystoreVersion,
		Address: addr,
		KDF:     keystoreKDF,
		KDFParams: argon2Params{
			Time:    defaultArgon2Time,
			Memory:  defaultArgon2Memory,
			Threads: defaultArgon2Threads,
			Salt:    base64.StdEncoding.EncodeToString(salt),
		},
		Cipher:     keystoreCipher,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}

	data, err := json.MarshalIndent(ks, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal keystore: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, keystoreDirPerm); err != nil {
		return fmt.Errorf("create keystore directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".identity.keystore.*.tmp")
	if err != nil {
		return fmt.Errorf("create temp keystore: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(keystoreFilePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp keystore: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp keystore: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp keystore: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp keystore: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp keystore: %w", err)
	}
	cleanup = false

	return nil
}

// LoadKeystore reads and decrypts the encrypted keystore at path using passphrase,
// reconstructing and verifying the stored Identity.
func LoadKeystore(path string, passphrase string) (*Identity, error) {
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: empty path", ErrInvalidKeystore)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read keystore: %w", err)
	}

	var ks keystoreFile
	if err := json.Unmarshal(data, &ks); err != nil {
		return nil, fmt.Errorf("%w: malformed json: %s", ErrInvalidKeystore, err.Error())
	}

	if ks.Version != KeystoreVersion {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrUnsupportedKeystoreVersion, ks.Version, KeystoreVersion)
	}
	if ks.Address == "" {
		return nil, fmt.Errorf("%w: missing address", ErrInvalidKeystore)
	}
	if ks.KDF != keystoreKDF {
		return nil, fmt.Errorf("%w: unsupported kdf %q", ErrInvalidKeystore, ks.KDF)
	}
	if ks.Cipher != keystoreCipher {
		return nil, fmt.Errorf("%w: unsupported cipher %q", ErrInvalidKeystore, ks.Cipher)
	}
	if ks.KDFParams.Time == 0 || ks.KDFParams.Memory == 0 || ks.KDFParams.Threads == 0 {
		return nil, fmt.Errorf("%w: invalid kdf_params", ErrInvalidKeystore)
	}

	salt, err := base64.StdEncoding.DecodeString(ks.KDFParams.Salt)
	if err != nil || len(salt) != keystoreSaltLen {
		return nil, fmt.Errorf("%w: invalid salt", ErrInvalidKeystore)
	}
	nonce, err := base64.StdEncoding.DecodeString(ks.Nonce)
	if err != nil || len(nonce) != keystoreNonceLen {
		return nil, fmt.Errorf("%w: invalid nonce", ErrInvalidKeystore)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(ks.Ciphertext)
	if err != nil || len(ciphertext) == 0 {
		return nil, fmt.Errorf("%w: invalid ciphertext", ErrInvalidKeystore)
	}

	passBytes := []byte(passphrase)
	defer clear(passBytes)

	key := argon2.IDKey(passBytes, salt, ks.KDFParams.Time, ks.KDFParams.Memory, ks.KDFParams.Threads, keystoreKeyLen)
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create aes-gcm: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("%w: invalid nonce length", ErrInvalidKeystore)
	}
	if len(ciphertext) < gcm.Overhead() {
		return nil, fmt.Errorf("%w: truncated ciphertext", ErrInvalidKeystore)
	}

	aad := keystoreAAD(ks.Version, ks.Address)
	seed, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	defer clear(seed)

	id, err := FromSeed(seed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid decrypted seed", ErrInvalidKeystore)
	}
	if id.Addr.String() != ks.Address {
		return nil, fmt.Errorf("%w: address mismatch", ErrInvalidKeystore)
	}

	return id, nil
}

func keystoreAAD(version int, address string) []byte {
	return []byte(fmt.Sprintf("geektalk-keystore-v%d:%s", version, address))
}
