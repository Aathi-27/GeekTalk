package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDefaultKeystorePath(t *testing.T) {
	dir := filepath.Join("some", "data", "dir")
	want := filepath.Join(dir, KeystoreFilename)
	if got := DefaultKeystorePath(dir); got != want {
		t.Errorf("DefaultKeystorePath(%q) = %q, want %q", dir, got, want)
	}
}

func TestSaveAndLoadKeystoreRoundTrip(t *testing.T) {
	orig, err := Generate()
	if err != nil {
		t.Fatalf("Generate() unexpected error: %v", err)
	}

	path := DefaultKeystorePath(t.TempDir())
	passphrase := "correct-horse-battery-staple"

	if err := SaveKeystore(path, orig, passphrase); err != nil {
		t.Fatalf("SaveKeystore() unexpected error: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile() unexpected error: %v", err)
	}

	var ks keystoreFile
	if err := json.Unmarshal(raw, &ks); err != nil {
		t.Fatalf("json.Unmarshal() unexpected error: %v", err)
	}
	if ks.Version != KeystoreVersion {
		t.Errorf("Version = %d, want %d", ks.Version, KeystoreVersion)
	}
	if ks.Address != orig.Addr.String() {
		t.Errorf("Address = %q, want %q", ks.Address, orig.Addr.String())
	}
	if ks.KDF != "argon2id" {
		t.Errorf("KDF = %q, want %q", ks.KDF, "argon2id")
	}
	if ks.KDFParams.Time != 1 || ks.KDFParams.Memory != 64*1024 || ks.KDFParams.Threads != 4 {
		t.Errorf("KDFParams = %+v, want time=1 memory=65536 threads=4", ks.KDFParams)
	}
	if ks.Cipher != "aes-256-gcm" {
		t.Errorf("Cipher = %q, want %q", ks.Cipher, "aes-256-gcm")
	}

	loaded, err := LoadKeystore(path, passphrase)
	if err != nil {
		t.Fatalf("LoadKeystore() unexpected error: %v", err)
	}
	if !loaded.Equal(orig) {
		t.Error("loaded Identity does not equal original Identity")
	}

	// Overwriting an existing keystore file must succeed and remain loadable.
	updated, err := Generate()
	if err != nil {
		t.Fatalf("second Generate() unexpected error: %v", err)
	}
	if err := SaveKeystore(path, updated, passphrase); err != nil {
		t.Fatalf("overwrite SaveKeystore() unexpected error: %v", err)
	}
	reloaded, err := LoadKeystore(path, passphrase)
	if err != nil {
		t.Fatalf("reload LoadKeystore() unexpected error: %v", err)
	}
	if !reloaded.Equal(updated) {
		t.Error("reloaded Identity does not equal updated Identity")
	}
}

func TestSaveKeystoreRandomizesSaltNonceCiphertext(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate() unexpected error: %v", err)
	}

	dir := t.TempDir()
	path1 := filepath.Join(dir, "k1.json")
	path2 := filepath.Join(dir, "k2.json")
	passphrase := "same-passphrase"

	if err := SaveKeystore(path1, id, passphrase); err != nil {
		t.Fatalf("first SaveKeystore() error: %v", err)
	}
	if err := SaveKeystore(path2, id, passphrase); err != nil {
		t.Fatalf("second SaveKeystore() error: %v", err)
	}

	ks1 := readKeystoreFile(t, path1)
	ks2 := readKeystoreFile(t, path2)

	if ks1.KDFParams.Salt == ks2.KDFParams.Salt {
		t.Error("expected different random salts across saves")
	}
	if ks1.Nonce == ks2.Nonce {
		t.Error("expected different random nonces across saves")
	}
	if ks1.Ciphertext == ks2.Ciphertext {
		t.Error("expected different ciphertexts across saves")
	}
}

func TestSaveKeystorePermissionsAndParentDirs(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate() unexpected error: %v", err)
	}

	nestedDir := filepath.Join(t.TempDir(), "a", "b", "c")
	path := DefaultKeystorePath(nestedDir)

	if err := SaveKeystore(path, id, "secret"); err != nil {
		t.Fatalf("SaveKeystore() unexpected error: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("os.Stat() unexpected error: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("keystore permissions = %04o, want 0600", perm)
		}
	}
}

func TestSaveKeystoreValidationErrors(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate() unexpected error: %v", err)
	}
	validPath := DefaultKeystorePath(t.TempDir())

	tests := []struct {
		name       string
		path       string
		id         *Identity
		passphrase string
		wantErr    error
	}{
		{
			name:       "empty path",
			path:       "",
			id:         id,
			passphrase: "secret",
			wantErr:    ErrInvalidKeystore,
		},
		{
			name:       "whitespace path",
			path:       "   ",
			id:         id,
			passphrase: "secret",
			wantErr:    ErrInvalidKeystore,
		},
		{
			name:       "nil identity",
			path:       validPath,
			id:         nil,
			passphrase: "secret",
			wantErr:    ErrNilIdentity,
		},
		{
			name:       "invalid private key length",
			path:       validPath,
			id:         &Identity{Private: ed25519.PrivateKey{1, 2, 3}, Addr: id.Addr},
			passphrase: "secret",
			wantErr:    ErrInvalidPrivateKey,
		},
		{
			name:       "empty address",
			path:       validPath,
			id:         &Identity{Private: id.Private},
			passphrase: "secret",
			wantErr:    ErrInvalidKeystore,
		},
		{
			name:       "empty passphrase",
			path:       validPath,
			id:         id,
			passphrase: "",
			wantErr:    ErrEmptyPassphrase,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := SaveKeystore(tt.path, tt.id, tt.passphrase)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("SaveKeystore() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestLoadKeystoreErrors(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatalf("Generate() unexpected error: %v", err)
	}

	dir := t.TempDir()
	validPath := DefaultKeystorePath(dir)
	passphrase := "strong-passphrase"
	if err := SaveKeystore(validPath, id, passphrase); err != nil {
		t.Fatalf("SaveKeystore() unexpected error: %v", err)
	}

	// Empty passphrase.
	if _, err := LoadKeystore(validPath, ""); !errors.Is(err, ErrEmptyPassphrase) {
		t.Errorf("empty passphrase error = %v, want %v", err, ErrEmptyPassphrase)
	}

	// Empty path.
	if _, err := LoadKeystore("", passphrase); !errors.Is(err, ErrInvalidKeystore) {
		t.Errorf("empty path error = %v, want %v", err, ErrInvalidKeystore)
	}

	// Missing file.
	missingPath := filepath.Join(dir, "does-not-exist.json")
	if _, err := LoadKeystore(missingPath, passphrase); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file error = %v, want %v", err, os.ErrNotExist)
	}

	// Wrong passphrase.
	if _, err := LoadKeystore(validPath, "wrong-passphrase"); !errors.Is(err, ErrWrongPassphrase) {
		t.Errorf("wrong passphrase error = %v, want %v", err, ErrWrongPassphrase)
	}

	// Malformed JSON.
	badJSONPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badJSONPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error: %v", err)
	}
	if _, err := LoadKeystore(badJSONPath, passphrase); !errors.Is(err, ErrInvalidKeystore) {
		t.Errorf("malformed JSON error = %v, want %v", err, ErrInvalidKeystore)
	}

	// Tampering and metadata validation cases.
	other, err := Generate()
	if err != nil {
		t.Fatalf("second Generate() unexpected error: %v", err)
	}

	tests := []struct {
		name    string
		mutate  func(ks *keystoreFile)
		wantErr error
	}{
		{
			name: "tampered ciphertext",
			mutate: func(ks *keystoreFile) {
				b := mustDecodeBase64(t, ks.Ciphertext)
				b[0] ^= 0xff
				ks.Ciphertext = base64.StdEncoding.EncodeToString(b)
			},
			wantErr: ErrWrongPassphrase,
		},
		{
			name: "tampered nonce",
			mutate: func(ks *keystoreFile) {
				b := mustDecodeBase64(t, ks.Nonce)
				b[0] ^= 0xff
				ks.Nonce = base64.StdEncoding.EncodeToString(b)
			},
			wantErr: ErrWrongPassphrase,
		},
		{
			name: "tampered address",
			mutate: func(ks *keystoreFile) {
				ks.Address = other.Addr.String()
			},
			wantErr: ErrWrongPassphrase,
		},
		{
			name: "unsupported version",
			mutate: func(ks *keystoreFile) {
				ks.Version = 99
			},
			wantErr: ErrUnsupportedKeystoreVersion,
		},
		{
			name: "unknown kdf",
			mutate: func(ks *keystoreFile) {
				ks.KDF = "scrypt"
			},
			wantErr: ErrInvalidKeystore,
		},
		{
			name: "unknown cipher",
			mutate: func(ks *keystoreFile) {
				ks.Cipher = "chacha20-poly1305"
			},
			wantErr: ErrInvalidKeystore,
		},
		{
			name: "zero kdf time",
			mutate: func(ks *keystoreFile) {
				ks.KDFParams.Time = 0
			},
			wantErr: ErrInvalidKeystore,
		},
		{
			name: "zero kdf memory",
			mutate: func(ks *keystoreFile) {
				ks.KDFParams.Memory = 0
			},
			wantErr: ErrInvalidKeystore,
		},
		{
			name: "zero kdf threads",
			mutate: func(ks *keystoreFile) {
				ks.KDFParams.Threads = 0
			},
			wantErr: ErrInvalidKeystore,
		},
		{
			name: "invalid salt length",
			mutate: func(ks *keystoreFile) {
				ks.KDFParams.Salt = base64.StdEncoding.EncodeToString([]byte("short"))
			},
			wantErr: ErrInvalidKeystore,
		},
		{
			name: "invalid nonce length",
			mutate: func(ks *keystoreFile) {
				ks.Nonce = base64.StdEncoding.EncodeToString([]byte("short"))
			},
			wantErr: ErrInvalidKeystore,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ks := readKeystoreFile(t, validPath)
			tt.mutate(&ks)
			mutatedPath := filepath.Join(dir, tt.name+".json")
			writeKeystoreFile(t, mutatedPath, ks)

			_, err := LoadKeystore(mutatedPath, passphrase)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("LoadKeystore(%s) error = %v, want %v", tt.name, err, tt.wantErr)
			}
		})
	}
}

func readKeystoreFile(t *testing.T, path string) keystoreFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile(%q) error: %v", path, err)
	}
	var ks keystoreFile
	if err := json.Unmarshal(data, &ks); err != nil {
		t.Fatalf("json.Unmarshal(%q) error: %v", path, err)
	}
	return ks
}

func writeKeystoreFile(t *testing.T, path string, ks keystoreFile) {
	t.Helper()
	data, err := json.MarshalIndent(ks, "", "  ")
	if err != nil {
		t.Fatalf("json.MarshalIndent() error: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("os.WriteFile(%q) error: %v", path, err)
	}
}

func mustDecodeBase64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64 decode error: %v", err)
	}
	return b
}
