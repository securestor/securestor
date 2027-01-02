package report

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/promotion/proof"
	"github.com/securestor/securestor/internal/replicate/receipt"
)

func signed(t *testing.T) ([]byte, ed25519.PublicKey, *auditchain.Signer) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(nil)
	s := auditchain.NewSigner(priv)
	now := time.Now().UTC()
	doc, err := Sign(s, &Report{ID: uuid.New(), TenantID: uuid.New(), CreatedAt: now, Limits: Limits, FileCount: 1,
		Files: []File{{Name: "app", Version: "1", Size: 3, Since: &now}}})
	if err != nil {
		t.Fatal(err)
	}
	return doc, s.PublicKey(), s
}

// No byte of a report can be changed, wherever it is.
func TestEveryByteCounts(t *testing.T) {
	doc, key, _ := signed(t)
	keys := []ed25519.PublicKey{key}
	if r, _, err := Verify(append(bytes.Clone(doc), '\n'), keys); err != nil || r.Files[0].Name != "app" {
		t.Fatal(err)
	}
	for i := range doc {
		for _, flip := range []byte{1, 0x20} { // 0x20: the other case of a letter
			bad := bytes.Clone(doc)
			bad[i] ^= flip
			if _, _, err := Verify(bad, keys); err == nil {
				t.Fatalf("byte %d changed from %q to %q and nothing was found", i, doc[i], bad[i])
			}
		}
	}
	if _, _, err := Verify(doc[:len(doc)-1], keys); err == nil {
		t.Error("a shortened report passes")
	}
}

func TestVerifyRefusesOtherDocuments(t *testing.T) {
	doc, key, s := signed(t)
	other, _, _ := ed25519.GenerateKey(nil)
	if _, _, err := Verify(doc, []ed25519.PublicKey{other}); err == nil {
		t.Error("the key of another installation passes")
	}
	foreign, err := receipt.Sign(s, receipt.Recall{ID: uuid.New(), TenantID: uuid.New()})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(foreign, []ed25519.PublicKey{key}); err == nil {
		t.Error("a recall receipt passes for a storage report")
	}
	if _, err := Sign(s, &Report{FileCount: 2}); err == nil {
		t.Error("a report without its files was signed")
	}
	raw, _ := json.Marshal(Report{ID: uuid.New(), TenantID: uuid.New()})
	wrong, _ := proof.Seal(s, statement{Type: statementType, PredicateType: PredicateType, Predicate: raw,
		Subject: []proof.Subject{{Name: "urn:securestor:tenant:" + uuid.NewString(), Digest: map[string]string{"sha256": sum(raw)}}}})
	if _, _, err := Verify(wrong, []ed25519.PublicKey{key}); err == nil {
		t.Error("a report about another subject passes")
	}
}
