package registry

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

func tfProviderOf(t *testing.T, kind, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("terraform-provider-" + kind)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(content))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func tfProviderFixture(t *testing.T) *fixture {
	f := tfFixture(t)
	f.svc.SigningKeys, f.svc.Sealer = &memKeys{keys: map[uuid.UUID][]byte{}}, testSealer()
	return f
}

type tfDescription struct {
	Protocols          []string
	OS, Arch, Filename string
	Shasum             string
	URL                string `json:"download_url"`
	Sums               string `json:"shasums_url"`
	Signature          string `json:"shasums_signature_url"`
	Keys               struct {
		GPG []struct {
			ID    string `json:"key_id"`
			Armor string `json:"ascii_armor"`
		} `json:"gpg_public_keys"`
	} `json:"signing_keys"`
}

func (f *fixture) tfDescribe(key, repo, path string) tfDescription {
	f.t.Helper()
	var d tfDescription
	decodeJSON(f.t, f.expect(f.do("GET", "/terraform/-/providers/"+repo+"/"+path, key, nil), 200).Body.Bytes(), &d)
	return d
}

// tfVerify does what the clients do before they install a provider. They send no API key for files.
func (f *fixture) tfVerify(d tfDescription) (file []byte, sums string) {
	f.t.Helper()
	get := func(url string) []byte { f.t.Helper(); return f.expect(f.do("GET", url, "", nil), 200).Body.Bytes() }
	file, list := get(d.URL), get(d.Sums)
	sum := sha256.Sum256(file)
	if hex.EncodeToString(sum[:]) != d.Shasum || !strings.Contains(string(list), d.Shasum+"  "+d.Filename+"\n") {
		f.t.Errorf("checksum %s of %s is not in\n%s", d.Shasum, d.Filename, list)
	}
	ring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(d.Keys.GPG[0].Armor))
	if err != nil {
		f.t.Fatal(err)
	}
	signer, err := openpgp.CheckDetachedSignature(ring, bytes.NewReader(list), bytes.NewReader(get(d.Signature)), nil)
	if err != nil {
		f.t.Fatalf("signature: %v", err)
	}
	if signer.PrimaryKey.KeyIdString() != d.Keys.GPG[0].ID || signer.PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoRSA {
		f.t.Errorf("signed by %s with algorithm %d", signer.PrimaryKey.KeyIdString(), signer.PrimaryKey.PubKeyAlgo)
	}
	return file, string(list)
}

func TestTerraformProvider(t *testing.T) {
	f := tfProviderFixture(t)
	linux, mac := tfProviderOf(t, "acme", "linux"), tfProviderOf(t, "acme", "mac")
	put := func(file string, body []byte, status int, headers ...string) {
		t.Helper()
		f.expect(f.do("PUT", "/terraform/infra/"+file, "key-a:rw", bytes.NewReader(body), headers...), status)
	}
	put("terraform-provider-acme_1.0.0_linux_amd64.zip", linux, 201)
	put("terraform-provider-acme_1.0.0_darwin_arm64.zip", mac, 201)
	put("terraform-provider-acme_1.0.0_linux_amd64.zip", linux, http.StatusConflict)
	put("terraform-provider-acme_2.0.0-rc.1_linux_amd64.zip", tfProviderOf(t, "acme", "new"), 201, "X-Terraform-Protocols", "5.0, 6.0")
	put("vpc/aws/1.0.0.tar.gz", tfArchiveOf(t, "main.tf", ""), 201)
	put("acme/aws/3.0.0.tar.gz", tfArchiveOf(t, "main.tf", ""), 201) // a module with the same first name
	if len(f.scanned) != 5 || f.scanned[0].Name != "acme/linux_amd64" || f.scanned[0].Version != "1.0.0" {
		t.Fatalf("scanned = %+v", f.scanned)
	}

	got := f.expect(f.do("GET", "/terraform/-/providers/infra/acme/versions", "key-a:ro", nil), 200).Body.String()
	for _, want := range []string{`{"version":"1.0.0","protocols":["5.0"],"platforms":[`, `{"os":"linux","arch":"amd64"}`, `{"os":"darwin","arch":"arm64"}`,
		`{"version":"2.0.0-rc.1","protocols":["5.0","6.0"],"platforms":[{"os":"linux","arch":"amd64"}]}`} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in %s", want, got)
		}
	}
	if strings.Contains(got, "3.0.0") {
		t.Errorf("a module is listed as a provider: %s", got)
	}

	d := f.tfDescribe("key-a:ro", "infra", "acme/1.0.0/download/linux/amd64")
	if d.OS != "linux" || d.Arch != "amd64" || d.Filename != "terraform-provider-acme_1.0.0_linux_amd64.zip" || len(d.Protocols) != 1 {
		t.Errorf("description = %+v", d)
	}
	file, sums := f.tfVerify(d)
	if !bytes.Equal(file, linux) {
		t.Error("the file differs from what was published")
	}
	// The lock file gets the checksums for all platforms of this version
	if strings.Count(sums, "\n") != 2 || !strings.Contains(sums, "darwin_arm64") || strings.Contains(sums, "2.0.0") {
		t.Errorf("checksums:\n%s", sums)
	}

	for _, path := range []string{"-/providers/infra/other/versions", "-/providers/infra/acme/9.0.0/download/linux/amd64", "-/providers/infra/acme/1.0.0/download/windows/amd64",
		"-/providers/infra/acme", "-/providers/infra/vpc/versions", "-/providers/none/acme/versions", "infra/acme/linux_amd64/versions", "infra/acme/linux_amd64/1.0.0/download"} {
		f.expect(f.do("GET", "/terraform/"+path, "key-a:ro", nil), 404)
	}
}

func TestTerraformRefusesBadProviders(t *testing.T) {
	f := tfProviderFixture(t)
	good := tfProviderOf(t, "acme", "x")
	for path, body := range map[string][]byte{
		"infra/terraform-provider-acme_v1.0.0_linux_amd64.zip": good, "infra/acme.zip": good, "infra/terraform-provider-acme_1.0.0_linux_amd64.zip": []byte("text"),
		"infra/terraform-provider-other_1.0.0_linux_amd64.zip": good, "my.infra/terraform-provider-acme_1.0.0_linux_amd64.zip": good,
	} {
		if r := f.tfPut("key-a:rw", path, body); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", path, r.Code, r.Body)
		}
	}
	const path = "infra/terraform-provider-acme_1.0.0_linux_amd64.zip"
	f.expect(f.do("PUT", "/terraform/"+path, "key-a:rw", bytes.NewReader(good), "X-Terraform-Protocols", "new"), http.StatusBadRequest)
	for key, status := range map[string]int{"": 401, "key-a:ro": 403, "key-a:viewer": 403} {
		f.expect(f.tfPut(key, path, good), status)
	}
	if len(f.scanned) != 0 {
		t.Errorf("stored %+v", f.scanned)
	}
}

func TestTerraformProviderAccess(t *testing.T) {
	f := tfProviderFixture(t)
	for _, key := range []string{"key-a:rw", "key-b:rw"} {
		for _, v := range []string{"1.0.0", "2.0.0"} {
			f.expect(f.tfPut(key, "infra/terraform-provider-acme_"+v+"_linux_amd64.zip", tfProviderOf(t, "acme", key+v)), 201)
		}
	}
	const path = "acme/1.0.0/download/linux/amd64"
	f.expect(f.do("GET", "/terraform/-/providers/infra/"+path, "", nil), 401)
	f.expect(f.do("GET", "/terraform/-/providers/infra/acme/versions", "", nil), 401)
	a, b := f.tfDescribe("key-a:ro", "infra", path), f.tfDescribe("key-b:rw", "infra", path)
	if a.Shasum == b.Shasum || a.Keys.GPG[0].ID == b.Keys.GPG[0].ID {
		t.Error("two organisations have the same file or key")
	}
	repoA, repoB := f.mem.repos[len(f.mem.repos)-3], f.mem.repos[len(f.mem.repos)-2]
	swap := strings.NewReplacer(f.tenantA.String(), f.tenantB.String(), repoA.ID.String(), repoB.ID.String())
	for _, url := range []string{strings.Replace(a.URL, "_1.0.0_", "_2.0.0_", 1), strings.Replace(a.Sums, "_1.0.0_", "_2.0.0_", 1), a.Sums[:strings.Index(a.Sums, "?")] + ".sig" + a.Sums[strings.Index(a.Sums, "?"):],
		swap.Replace(a.URL), swap.Replace(a.Signature), a.URL[:strings.Index(a.URL, "?")]} {
		f.expect(f.do("GET", url, "", nil), 403)
	}
	// Blocked: the description stays readable, since the clients take a refusal there for a wrong key
	f.blocked["acme/linux_amd64@1.0.0"] = true
	blocked := f.tfDescribe("key-a:ro", "infra", path)
	if r := f.expect(f.do("GET", blocked.URL, "", nil), 403); !strings.Contains(r.Body.String(), "2 critical") {
		t.Errorf("no reason: %s", r.Body)
	}
}

func TestTerraformProviderInVirtualRepository(t *testing.T) {
	f := tfProviderFixture(t)
	first := f.mem.repos[len(f.mem.repos)-3]
	second := &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "more", Type: "terraform", RepositoryType: "local"}
	all := &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "all", Type: "terraform", RepositoryType: "virtual"}
	f.mem.repos = append(f.mem.repos, second, all)
	f.svc.Virtual = &fakeVirtual{members: map[uuid.UUID][]*models.Repository{all.ID: {first, second}}}
	f.svc.Backend = WithVirtual(f.mem)
	f.expect(f.tfPut("key-a:rw", "infra/terraform-provider-acme_1.0.0_linux_amd64.zip", tfProviderOf(t, "acme", "first")), 201)
	f.expect(f.tfPut("key-a:rw", "more/terraform-provider-acme_2.0.0_linux_amd64.zip", tfProviderOf(t, "acme", "second")), 201)
	if got := f.expect(f.do("GET", "/terraform/-/providers/all/acme/versions", "key-a:ro", nil), 200).Body.String(); !strings.Contains(got, `"1.0.0"`) || !strings.Contains(got, `"2.0.0"`) {
		t.Errorf("versions = %s", got)
	}
	through := f.tfDescribe("key-a:ro", "all", "acme/2.0.0/download/linux/amd64")
	f.tfVerify(through)
	if direct := f.tfDescribe("key-a:ro", "more", "acme/2.0.0/download/linux/amd64"); direct.Keys.GPG[0].ID != through.Keys.GPG[0].ID {
		t.Error("the virtual repository signs with another key")
	}
}
