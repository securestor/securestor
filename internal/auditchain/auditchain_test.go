package auditchain

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestKeyFileCreatedOnceAndReused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "audit.key")
	a, created, err := LoadOrCreateKeyFile(path)
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", fi.Mode().Perm())
	}
	b, created, err := LoadOrCreateKeyFile(path)
	if err != nil || created || a.KeyID() != b.KeyID() {
		t.Fatalf("reload: %v %v %s %s", created, err, a.KeyID(), b.KeyID())
	}
	if err := os.WriteFile(path, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateKeyFile(path); err == nil {
		t.Fatal("corrupt key file accepted")
	}
}

func TestSignerFromEnv(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed) //nolint:errcheck
	env := map[string]string{"AUDIT_CHAIN_SIGNING_KEY": base64.StdEncoding.EncodeToString(seed)}
	lookup := func(k, def string) string {
		if v, ok := env[k]; ok {
			return v
		}
		return def
	}
	s, created, err := SignerFromEnv(lookup, t.TempDir())
	if err != nil || created || s.KeyID() != KeyID(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)) {
		t.Fatalf("env key: %v %v", created, err)
	}
	env["AUDIT_CHAIN_SIGNING_KEY"] = "short"
	if _, _, err := SignerFromEnv(lookup, t.TempDir()); err == nil {
		t.Fatal("bad env key accepted")
	}
	delete(env, "AUDIT_CHAIN_SIGNING_KEY")
	dir := t.TempDir()
	if _, created, err := SignerFromEnv(lookup, dir); err != nil || !created {
		t.Fatalf("default key file: %v %v", created, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "keys", "audit-chain-ed25519.key")); err != nil {
		t.Fatal(err)
	}
}

func TestCheckpointSignatureCoversEveryField(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	svc := NewService(nil, NewSigner(priv))
	cp := Checkpoint{TenantID: uuid.New(), Seq: 42, EntryHash: []byte{1, 2, 3},
		CreatedAt: time.Date(2026, 12, 16, 10, 0, 0, 123000, time.UTC), KeyID: svc.Signer().KeyID()}
	cp.Signature = ed25519.Sign(priv, cp.Message())
	if p := svc.VerifySignature(cp); p != "" {
		t.Fatalf("valid checkpoint: %s", p)
	}
	for name, mutate := range map[string]func(*Checkpoint){
		"tenant": func(c *Checkpoint) { c.TenantID = uuid.New() },
		"seq":    func(c *Checkpoint) { c.Seq++ },
		"hash":   func(c *Checkpoint) { c.EntryHash = []byte{1, 2, 4} },
		"time":   func(c *Checkpoint) { c.CreatedAt = c.CreatedAt.Add(time.Microsecond) },
	} {
		c := cp
		mutate(&c)
		if p := svc.VerifySignature(c); !strings.Contains(p, "does not verify") {
			t.Errorf("%s changed, got %q", name, p)
		}
	}
	c := cp
	c.KeyID = "0000000000000000"
	if p := svc.VerifySignature(c); !strings.Contains(p, "unknown key") {
		t.Errorf("unknown key: %q", p)
	}
}

func TestParsePublicKeys(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	keys, err := ParsePublicKeys(" " + base64.StdEncoding.EncodeToString(pub) + " ,")
	if err != nil || len(keys) != 1 {
		t.Fatalf("%v %v", keys, err)
	}
	if _, err := ParsePublicKeys("abc"); err == nil {
		t.Fatal("bad key accepted")
	}
}
