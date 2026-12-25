package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/promotion/proof"
)

func TestVerifyPromotion(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	signer := auditchain.NewSigner(priv)
	tenant, content := uuid.New(), []byte("firmware")
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	doc, err := proof.Sign(signer, proof.Promotion{ID: uuid.New(), TenantID: tenant, Build: proof.Build{Name: "fw", Number: "7"},
		Lifecycle: "standard", Stage: "release", Kind: "override", Checks: []proof.Check{{Name: "policy: fw", Status: "overridden"}}},
		proof.Gate{}, []proof.Subject{{Name: "fw.bin", Digest: map[string]string{"sha256": digest}}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	keyFile, _ := proof.KeyFile(tenant, []ed25519.PublicKey{signer.PublicKey()})
	bare, _ := proof.PEM(signer.PublicKey())

	// the proof and the keys come from the server
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/promotions" && r.URL.Query().Get("stage") == "release" && r.URL.Query().Get("build_id") == "b1":
			_, _ = w.Write([]byte(`{"promotions":[{"id":"p1"}]}`))
		case r.URL.Path == "/api/v1/promotions":
			_, _ = w.Write([]byte(`{"promotions":[]}`))
		case r.URL.Path == "/api/v1/promotions/p1/proof":
			_, _ = w.Write(doc)
		case r.URL.Path == "/api/v1/promotions/keys" && r.URL.Query().Get("format") == "pem":
			_, _ = w.Write(keyFile)
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	run := func(args ...string) (string, error) {
		root := newRootCmd()
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(append(args, "--server", api.URL, "--api-key", "k"))
		err := root.Execute()
		return out.String(), err
	}
	for name, data := range map[string][]byte{"fw.bin": content, "other.bin": []byte("x"), "bare.pem": bare} {
		if err := os.WriteFile(path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := run("build", "proof", "release", "--build", "b1", "-o", path("proof.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := run("build", "proof", "qa", "--build", "b1"); err == nil || !strings.Contains(err.Error(), "not entered qa") {
		t.Fatal(err)
	}
	if _, err := run("promotion-keys", "-o", path("keys.pem")); err != nil {
		t.Fatal(err)
	}

	ok := []string{"--proof", path("proof.json"), "--key", path("keys.pem"), "--stage", "release"}
	for _, what := range []string{path("fw.bin"), "sha256:" + digest} {
		out, err := run(append([]string{"verify-promotion", what}, ok...)...)
		if err != nil || !strings.Contains(out, "verified: fw #7 entered release") || !strings.Contains(out, "overrode") {
			t.Fatalf("%s %v", out, err)
		}
	}
	for want, args := range map[string][]string{
		"not about this file": append([]string{path("other.bin")}, ok...),
		"for stage":           {path("fw.bin"), "--proof", path("proof.json"), "--key", path("keys.pem"), "--stage", "qa"},
		"another tenant":      append([]string{path("fw.bin"), "--tenant-id", uuid.NewString()}, ok...),
		"names no tenant":     {path("fw.bin"), "--proof", path("proof.json"), "--key", path("bare.pem"), "--stage", "release"},
		"overrode":            append([]string{path("fw.bin"), "--refuse-overridden"}, ok...),
		"for project":         append([]string{path("fw.bin"), "--project", "app"}, ok...),
		"for lifecycle":       append([]string{path("fw.bin"), "--lifecycle", "x"}, ok...),
	} {
		if _, err := run(append([]string{"verify-promotion"}, args...)...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}
