package encrypt

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalKMSRoundTripAndTamper(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	c, err := NewLocalKMSClient(key)
	if err != nil {
		t.Fatal(err)
	}
	dk, err := c.GenerateDataKey("tenant")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(dk.Ciphertext, dk.Plaintext) {
		t.Fatal("wrapped key contains the plaintext key")
	}
	got, err := c.Decrypt("tenant", dk.Ciphertext)
	if err != nil || !bytes.Equal(got, dk.Plaintext) {
		t.Fatalf("round trip failed: %v", err)
	}
	bad := append([]byte{}, dk.Ciphertext...)
	bad[len(bad)-1] ^= 1
	if _, err := c.Decrypt("tenant", bad); err == nil {
		t.Fatal("tampered wrapped key must not decrypt")
	}
	other := make([]byte, 32)
	rand.Read(other)
	c2, _ := NewLocalKMSClient(other)
	if _, err := c2.Decrypt("tenant", dk.Ciphertext); err == nil {
		t.Fatal("another master key must not decrypt")
	}
}

func TestLocalKMSKeyFile(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	path := filepath.Join(dir, "master.key")
	os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n"), 0o600)
	if _, err := NewLocalKMSClientFromFile(path); err != nil {
		t.Fatalf("hex key file: %v", err)
	}
	os.Chmod(path, 0o666)
	if _, err := NewLocalKMSClientFromFile(path); err == nil {
		t.Fatal("a key file others can write must be refused")
	}
	zero := filepath.Join(dir, "zero.key")
	os.WriteFile(zero, make([]byte, 32), 0o600)
	if _, err := NewLocalKMSClientFromFile(zero); err == nil {
		t.Fatal("an all-zero key must be refused")
	}
	if _, err := NewLocalKMSClientFromFile(""); err == nil {
		t.Fatal("an unset path must be refused")
	}
}
