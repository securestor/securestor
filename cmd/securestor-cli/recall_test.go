package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/promotion/proof"
	"github.com/securestor/securestor/internal/replicate/receipt"
)

func TestVerifyRecall(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	signer := auditchain.NewSigner(priv)
	tenant := uuid.New()
	doc, err := receipt.Sign(signer, receipt.Recall{ID: uuid.New(), TenantID: tenant, FinishedAt: time.Now().UTC(), Limits: receipt.Limits,
		Targets: []receipt.Target{{Name: "nas\x1b[31m", Kind: "folder", Location: "/mnt/nas", FilesRemoved: 7, OlderVersions: receipt.VersionsNotChecked}}})
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := proof.KeyFile(tenant, []ed25519.PublicKey{signer.PublicKey()})
	foreign, _ := proof.KeyFile(uuid.New(), []ed25519.PublicKey{signer.PublicKey()})
	bare, _ := proof.PEM(signer.PublicKey())
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	for name, data := range map[string][]byte{"r.json": doc, "damaged.json": bytes.Replace(doc, []byte(`"sig":"`), []byte(`"sig":"AAAA`), 1),
		"keys.pem": keys, "foreign.pem": foreign, "bare.pem": bare} {
		if err := os.WriteFile(path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (string, error) {
		root := newRootCmd()
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(append([]string{"verify-recall"}, args...))
		err := root.Execute()
		return out.String(), err
	}
	out, err := run(path("r.json"), "--key", path("keys.pem"))
	if err != nil || !strings.Contains(out, "verified: copies of all repositories") || !strings.Contains(out, "7 files") ||
		!strings.Contains(out, "does not say whether") || !strings.Contains(out, "Backups") || strings.Contains(out, "\x1b") {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := run(path("r.json"), "--key", path("bare.pem"), "--tenant-id", tenant.String()); err != nil {
		t.Error(err)
	}
	for _, args := range [][]string{
		{path("damaged.json"), "--key", path("keys.pem")},
		{path("r.json"), "--key", path("foreign.pem")},
		{path("r.json"), "--key", path("bare.pem")},
		{path("r.json")},
	} {
		if out, err := run(args...); err == nil {
			t.Errorf("%v passes: %s", args, out)
		}
	}
}
