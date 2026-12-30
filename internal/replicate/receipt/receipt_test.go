package receipt

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/promotion/proof"
)

func TestReceipt(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	s := auditchain.NewSigner(priv)
	repo := uuid.New()
	r := Recall{ID: uuid.New(), TenantID: uuid.New(), RepositoryID: &repo, FinishedAt: time.Now().UTC(),
		Targets: []Target{{Name: "n", FilesRemoved: 3}}, Limits: Limits}
	doc, err := Sign(s, r)
	if err != nil {
		t.Fatal(err)
	}
	got, id, err := Verify(doc, []ed25519.PublicKey{other, pub})
	if err != nil || got.ID != r.ID || *got.RepositoryID != repo || got.Targets[0].FilesRemoved != 3 || id != s.KeyID() {
		t.Fatalf("%+v %q %v", got, id, err)
	}
	if _, _, err := Verify(doc, []ed25519.PublicKey{other}); err == nil {
		t.Error("another key verifies it")
	}
	var env map[string]any
	_ = json.Unmarshal(doc, &env)
	body, _ := base64.StdEncoding.DecodeString(env["payload"].(string))
	env["payload"] = base64.StdEncoding.EncodeToString(bytes.Replace(body, []byte(`"files_removed":3`), []byte(`"files_removed":4`), 1))
	changed, _ := json.Marshal(env)
	if bytes.Equal(changed, doc) {
		t.Fatal("nothing changed")
	}
	if _, _, err := Verify(changed, []ed25519.PublicKey{pub}); err == nil {
		t.Error("a changed receipt verifies")
	}
	// The same key signs promotion proofs: neither passes as the other
	p, err := proof.Sign(s, proof.Promotion{ID: uuid.New(), TenantID: r.TenantID}, proof.Gate{}, []proof.Subject{{Name: "a", Digest: map[string]string{"sha256": sum(nil)}}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(p, []ed25519.PublicKey{pub}); err == nil {
		t.Error("a promotion proof passes as a receipt")
	}
	if _, err := proof.Verify(doc, []ed25519.PublicKey{pub}); err == nil {
		t.Error("a receipt passes as a promotion proof")
	}
}
