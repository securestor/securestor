package encrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// LocalKMSClient wraps keys with a 256-bit master key read from a file, using
// AES-256-GCM. It is the key store for installations without a cloud KMS
// (on-premises, air-gapped): ENCRYPTION_MODE=local, LOCAL_KMS_KEY_FILE=<path>.
//
// The master key file must live outside the data and backup volumes (it is
// what makes a stolen disk or backup unreadable) and be backed up separately:
// without it, encrypted content cannot be recovered.
type LocalKMSClient struct {
	aead cipher.AEAD
}

// localKMSMagic prefixes every wrapped value so a wrong key or foreign data is
// reported clearly instead of as a generic authentication failure.
var localKMSMagic = []byte("sslkms1")

// NewLocalKMSClientFromFile loads the master key: 32 raw bytes, or 64 hex
// characters, or base64 of 32 bytes.
func NewLocalKMSClientFromFile(path string) (*LocalKMSClient, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("LOCAL_KMS_KEY_FILE is not set")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("local KMS key file: %w", err)
	}
	// Readability is left to the mount (Compose keeps it in a private 0700
	// directory, Kubernetes mounts secrets read-only), but a key file that
	// others can replace would let them choose the key: refuse that.
	if info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("local KMS key file %s must not be writable by group or others", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("local KMS key file %s is not a regular file", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("local KMS key file: %w", err)
	}
	key, err := parseMasterKey(raw)
	if err != nil {
		return nil, fmt.Errorf("local KMS key file %s: %w", path, err)
	}
	return NewLocalKMSClient(key)
}

// NewLocalKMSClient builds a client from a 32-byte master key.
func NewLocalKMSClient(key []byte) (*LocalKMSClient, error) {
	if len(key) != 32 {
		return nil, errors.New("master key must be 32 bytes")
	}
	if bytes.Equal(key, make([]byte, 32)) {
		return nil, errors.New("master key is all zeros")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &LocalKMSClient{aead: aead}, nil
}

func parseMasterKey(raw []byte) ([]byte, error) {
	if len(raw) == 32 {
		return raw, nil
	}
	text := strings.TrimSpace(string(raw))
	if b, err := hex.DecodeString(text); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(text); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("expected 32 raw bytes, 64 hex characters or base64 of 32 bytes (generate with: openssl rand -hex 32)")
}

// Encrypt wraps plaintext with the master key.
func (c *LocalKMSClient) Encrypt(keyID string, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte{}, localKMSMagic...)
	out = append(out, nonce...)
	return c.aead.Seal(out, nonce, plaintext, localKMSMagic), nil
}

// Decrypt unwraps a value produced by Encrypt.
func (c *LocalKMSClient) Decrypt(keyID string, ciphertext []byte) ([]byte, error) {
	if !bytes.HasPrefix(ciphertext, localKMSMagic) {
		return nil, errors.New("not wrapped by the local KMS (wrong ENCRYPTION_MODE?)")
	}
	rest := ciphertext[len(localKMSMagic):]
	if len(rest) < c.aead.NonceSize() {
		return nil, errors.New("wrapped key is truncated")
	}
	plaintext, err := c.aead.Open(nil, rest[:c.aead.NonceSize()], rest[c.aead.NonceSize():], localKMSMagic)
	if err != nil {
		return nil, errors.New("cannot unwrap key: wrong master key or corrupted data")
	}
	return plaintext, nil
}

// GenerateDataKey returns a fresh 256-bit data key and its wrapped form.
func (c *LocalKMSClient) GenerateDataKey(keyID string) (*DataKey, error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	wrapped, err := c.Encrypt(keyID, dek)
	if err != nil {
		return nil, err
	}
	return &DataKey{Plaintext: dek, Ciphertext: wrapped, KeyID: keyID}, nil
}
