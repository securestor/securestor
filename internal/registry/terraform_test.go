package registry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

func tfArchiveOf(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))})
	_, _ = tw.Write([]byte(content))
	if tw.Close() != nil || gz.Close() != nil {
		t.Fatal("close failed")
	}
	return buf.Bytes()
}

func tfFixture(t *testing.T) *fixture {
	f := newFixture(t)
	f.svc.DownloadKey = []byte("0123456789abcdef0123456789abcdef")
	for _, r := range []models.Repository{{TenantID: f.tenantA, Name: "infra"}, {TenantID: f.tenantB, Name: "infra"}, {TenantID: f.tenantA, Name: "my.infra"}} {
		r.ID, r.Type, r.RepositoryType = uuid.New(), "terraform", "local"
		f.mem.repos = append(f.mem.repos, &r)
	}
	f.svc.RegisterTerraform(f.router)
	return f
}

func (f *fixture) tfPut(key, path string, body []byte) *httptest.ResponseRecorder {
	return f.do("PUT", "/terraform/"+path, key, bytes.NewReader(body))
}

// tfAddress asks for a version and returns the address of its file.
func (f *fixture) tfAddress(key, version string) string {
	base := "/terraform/infra/vpc/aws/" + version
	get := f.expect(f.do("GET", base+"/download", key, nil), http.StatusNoContent).Header().Get("X-Terraform-Get")
	if !strings.HasPrefix(get, "./module.tar.gz?archive=tar.gz&") {
		f.t.Fatalf("X-Terraform-Get = %q", get)
	}
	return base + strings.TrimPrefix(get, ".")
}

func TestTerraformPublishAndDownload(t *testing.T) {
	f := tfFixture(t)
	if got := f.expect(f.do("GET", "/.well-known/terraform.json", "", nil), 200).Body.String(); got != `{"modules.v1":"/terraform/","providers.v1":"/terraform/-/providers/"}` {
		t.Errorf("discovery = %s", got)
	}
	module := tfArchiveOf(t, "main.tf", `variable "a" {}`)
	for _, v := range []string{"1.0.0", "1.10.0-rc.1"} {
		f.expect(f.tfPut("key-a:rw", "infra/vpc/aws/"+v+".tar.gz", module), http.StatusCreated)
	}
	f.expect(f.tfPut("key-a:rw", "infra/vpc/aws/1.0.0.tar.gz", module), http.StatusConflict)
	if len(f.scanned) != 2 || f.scanned[0].Type != "terraform" || f.scanned[0].Name != "vpc/aws" || f.scanned[0].Version != "1.0.0" {
		t.Fatalf("scanned = %+v", f.scanned)
	}
	var list struct {
		Modules []struct{ Versions []struct{ Version string } }
	}
	decodeJSON(t, f.expect(f.do("GET", "/terraform/infra/vpc/aws/versions", "key-a:ro", nil), 200).Body.Bytes(), &list)
	if len(list.Modules) != 1 || len(list.Modules[0].Versions) != 2 {
		t.Errorf("versions = %+v", list)
	}
	// The file is fetched without the API key
	if got := f.expect(f.do("GET", f.tfAddress("key-a:ro", "1.0.0"), "", nil), 200).Body.Bytes(); !bytes.Equal(got, module) {
		t.Error("the file differs from what was published")
	}
	for path, status := range map[string]int{
		"infra/vpc/gcp/versions": 404, "infra/vpc/aws/2.0.0/download": 404, "infra/vpc": 404, "none/vpc/aws/versions": 404,
	} {
		f.expect(f.do("GET", "/terraform/"+path, "key-a:ro", nil), status)
	}
}

func TestTerraformRefusesBadModules(t *testing.T) {
	f := tfFixture(t)
	good := tfArchiveOf(t, "main.tf", "")
	for path, body := range map[string][]byte{
		"infra/vpc/AWS/1.0.0.tar.gz": good, "infra/vpc/aws/v1.0.0.tar.gz": good, "infra/vpc/aws": good,
		"my.infra/vpc/aws/1.0.0.tar.gz": good, "infra/vpc/aws/1.0.0.tar.gz": []byte("text"),
		"infra/vpc/aws/1.0.1.tar.gz": tfArchiveOf(t, "vpc/main.tf", ""), "infra/vpc/aws/1.0.2.tar.gz": tfArchiveOf(t, "../main.tf", ""),
	} {
		if r := f.tfPut("key-a:rw", path, body); r.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", path, r.Code, r.Body)
		}
	}
	f.expect(f.tfPut("key-a:rw", "infra/vpc/aws/1.0.3.tar.gz", make([]byte, 2<<20)), http.StatusRequestEntityTooLarge)
	if len(f.scanned) != 0 {
		t.Errorf("stored %+v", f.scanned)
	}
}

func TestTerraformAccess(t *testing.T) {
	f := tfFixture(t)
	module := tfArchiveOf(t, "main.tf", "")
	for key, status := range map[string]int{"": 401, "wrong": 401, "key-a:ro": 403, "key-a:viewer": 403} {
		f.expect(f.tfPut(key, "infra/vpc/aws/1.0.0.tar.gz", module), status)
	}
	f.expect(f.tfPut("key-a:rw", "infra/vpc/aws/1.0.0.tar.gz", module), 201)
	for _, p := range []string{"versions", "1.0.0/download"} {
		f.expect(f.do("GET", "/terraform/infra/vpc/aws/"+p, "", nil), 401)
		f.expect(f.do("GET", "/terraform/infra/vpc/aws/"+p, "key-b:rw", nil), 404)
	}
	addr := f.tfAddress("key-a:ro", "1.0.0")
	f.blocked["vpc/aws@1.0.0"] = true
	if r := f.expect(f.do("GET", "/terraform/infra/vpc/aws/1.0.0/download", "key-a:ro", nil), 403); !strings.Contains(r.Body.String(), "2 critical") {
		t.Errorf("no reason: %s", r.Body)
	}
	f.expect(f.do("GET", addr, "", nil), 403) // also with an address from before
	delete(f.blocked, "vpc/aws@1.0.0")
	f.expect(f.do("GET", addr, "", nil), 200)
	f.svc.TenantStatus = func(context.Context, uuid.UUID) (string, error) { return "suspended", nil }
	f.expect(f.do("GET", addr, "", nil), 403)
}

func TestTerraformAddressIsOnlyForOneFile(t *testing.T) {
	f := tfFixture(t)
	module := tfArchiveOf(t, "main.tf", "")
	for _, v := range []string{"1.0.0", "2.0.0"} {
		f.expect(f.tfPut("key-a:rw", "infra/vpc/aws/"+v+".tar.gz", module), 201)
		f.expect(f.tfPut("key-b:rw", "infra/vpc/aws/"+v+".tar.gz", module), 201)
	}
	addr := f.tfAddress("key-a:ro", "1.0.0")
	repoA, repoB := f.mem.repos[len(f.mem.repos)-3], f.mem.repos[len(f.mem.repos)-2]
	past := strconv.FormatInt(time.Now().Add(-time.Second).Unix(), 10)
	for name, a := range map[string]string{
		"other version":    strings.Replace(addr, "/1.0.0/", "/2.0.0/", 1),
		"other repository": strings.Replace(addr, repoA.ID.String(), repoB.ID.String(), 1),
		"other tenant":     strings.NewReplacer(f.tenantA.String(), f.tenantB.String(), repoA.ID.String(), repoB.ID.String()).Replace(addr),
		"longer":           strings.Replace(addr, "expires=", "expires=9", 1),
		"no signature":     addr[:strings.Index(addr, "&signature=")],
		"nothing":          "/terraform/infra/vpc/aws/1.0.0/module.tar.gz",
		"expired": "/terraform/infra/vpc/aws/1.0.0/module.tar.gz?tenant=" + f.tenantA.String() + "&repository=" + repoA.ID.String() +
			"&expires=" + past + "&signature=" + f.svc.tfSign(repoA, "vpc/aws", "1.0.0", past),
	} {
		if r := f.do("GET", a, "", nil); a == addr || r.Code != 403 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	f.svc.DownloadKey = nil
	r := f.do("GET", "/terraform/infra/vpc/aws/1.0.0/module.tar.gz?tenant="+f.tenantA.String()+"&repository="+repoA.ID.String()+
		"&expires=9999999999&signature="+f.svc.tfSign(repoA, "vpc/aws", "1.0.0", "9999999999"), "", nil)
	f.expect(r, 403) // a server without a key gives nothing out
}
