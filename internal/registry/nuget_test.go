package registry

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

func nupkg(t *testing.T, id, version string, extra map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := map[string]string{
		id + ".nuspec": fmt.Sprintf(`<?xml version="1.0"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>%s</id><version>%s</version><authors>Contoso</authors>
    <description>%s utilities</description>
    <license type="expression">MIT</license>
    <tags>json tools</tags>
    <dependencies>
      <group targetFramework="net8.0"><dependency id="Newtonsoft.Json" version="[13.0.1, )" /></group>
    </dependencies>
  </metadata>
</package>`, id, version, id),
		"lib/net8.0/" + id + ".dll": "MZ",
	}
	for k, v := range extra {
		files[k] = v
	}
	for name, content := range files {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// nugetPushBody is what `dotnet nuget push` sends: one multipart file part.
func nugetPushBody(data []byte) (io.Reader, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	w, _ := mw.CreateFormFile("package", "package.nupkg")
	_, _ = w.Write(data)
	_ = mw.Close()
	return &buf, mw.FormDataContentType()
}

func nugetFixture(t *testing.T) *fixture {
	f := newFixture(t)
	f.mem.repos = append(f.mem.repos,
		&models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "dotnet", Type: "nuget", RepositoryType: "local"},
		&models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "nuget-org", Type: "nuget", RepositoryType: "remote", RemoteURL: "https://api.nuget.org/v3/index.json"},
		&models.Repository{ID: uuid.New(), TenantID: f.tenantB, Name: "dotnet", Type: "nuget", RepositoryType: "local"},
	)
	f.svc.RegisterNuGet(f.router)
	return f
}

// push uses the X-NuGet-ApiKey header, as `dotnet nuget push -k` does.
func (f *fixture) nugetPush(repo, key string, data []byte) *httptest.ResponseRecorder {
	body, ct := nugetPushBody(data)
	return f.do(http.MethodPut, "/nuget/"+repo+"/api/v2/package", "", body, "Content-Type", ct, "X-NuGet-ApiKey", key)
}

func decodeJSON(t *testing.T, body []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(body, v); err != nil {
		t.Fatalf("not JSON: %v: %s", err, body)
	}
}

func TestNuGetPushRestoreAndMetadata(t *testing.T) {
	f := nugetFixture(t)
	pkg := nupkg(t, "Contoso.Utils", "1.2.0", nil)
	f.expect(f.nugetPush("dotnet", "key-a:rw", pkg), http.StatusCreated)
	f.expect(f.nugetPush("dotnet", "key-a:rw", nupkg(t, "Contoso.Utils", "1.10.0", nil)), http.StatusCreated)
	f.expect(f.nugetPush("dotnet", "key-a:rw", nupkg(t, "Contoso.Utils", "2.0.0-beta.1", map[string]string{"tools/init.ps1": "iex"})), http.StatusCreated)
	if len(f.scanned) != 3 || f.scanned[0].Type != "nuget" || f.scanned[0].Name != "contoso.utils" || f.scanned[0].Version != "1.2.0" {
		t.Fatalf("scanned = %+v", f.scanned)
	}
	// Versions are immutable
	f.expect(f.nugetPush("dotnet", "key-a:rw", pkg), http.StatusConflict)
	f.expect(f.nugetPush("dotnet", "key-a:ro", nupkg(t, "Other", "1.0.0", nil)), http.StatusForbidden)
	f.expect(f.nugetPush("dotnet", "", pkg), http.StatusUnauthorized)

	// Service index
	w := f.expect(f.do("GET", "/nuget/dotnet/v3/index.json", "key-a:ro", nil), http.StatusOK)
	var idx struct {
		Resources []struct {
			ID   string `json:"@id"`
			Type string `json:"@type"`
		} `json:"resources"`
	}
	decodeJSON(t, w.Body.Bytes(), &idx)
	types := map[string]string{}
	for _, r := range idx.Resources {
		types[r.Type] = r.ID
	}
	if !strings.HasSuffix(types["PackagePublish/2.0.0"], "/nuget/dotnet/api/v2/package") ||
		!strings.HasSuffix(types["PackageBaseAddress/3.0.0"], "/nuget/dotnet/v3/flatcontainer/") ||
		!strings.HasSuffix(types["RegistrationsBaseUrl/3.6.0"], "/nuget/dotnet/v3/registration/") ||
		!strings.HasSuffix(types["SearchQueryService/3.5.0"], "/nuget/dotnet/v3/search") {
		t.Fatalf("service index = %v", types)
	}

	// Flat container: versions in NuGet order, case-insensitive ID
	w = f.expect(f.do("GET", "/nuget/dotnet/v3/flatcontainer/CONTOSO.UTILS/index.json", "key-a:ro", nil), http.StatusOK)
	var versions struct{ Versions []string }
	decodeJSON(t, w.Body.Bytes(), &versions)
	if strings.Join(versions.Versions, ",") != "1.2.0,1.10.0,2.0.0-beta.1" {
		t.Fatalf("versions = %v", versions.Versions)
	}
	w = f.expect(f.do("GET", "/nuget/dotnet/v3/flatcontainer/contoso.utils/1.2.0/contoso.utils.1.2.0.nupkg", "key-a:ro", nil), http.StatusOK)
	if !bytes.Equal(w.Body.Bytes(), pkg) {
		t.Fatal("downloaded package differs")
	}
	w = f.expect(f.do("GET", "/nuget/dotnet/v3/flatcontainer/contoso.utils/1.2.0/contoso.utils.nuspec", "key-a:ro", nil), http.StatusOK)
	if !strings.Contains(w.Body.String(), "<id>Contoso.Utils</id>") {
		t.Fatalf("nuspec = %s", w.Body.String())
	}
	f.expect(f.do("GET", "/nuget/dotnet/v3/flatcontainer/contoso.utils/1.2.0/other.1.2.0.nupkg", "key-a:ro", nil), http.StatusNotFound)
	f.expect(f.do("GET", "/nuget/dotnet/v3/flatcontainer/contoso.utils/9.9.9/contoso.utils.9.9.9.nupkg", "key-a:ro", nil), http.StatusNotFound)
	f.expect(f.do("GET", "/nuget/dotnet/v3/flatcontainer/missing/index.json", "key-a:ro", nil), http.StatusNotFound)

	// Registration: every version inline, with dependency groups and original casing
	w = f.expect(f.do("GET", "/nuget/dotnet/v3/registration/contoso.utils/index.json", "key-a:ro", nil), http.StatusOK)
	var reg struct {
		Count int
		Items []struct {
			Count        int
			Lower, Upper string
			Items        []nugetLeaf
		}
	}
	decodeJSON(t, w.Body.Bytes(), &reg)
	if reg.Count != 1 || reg.Items[0].Count != 3 || reg.Items[0].Lower != "1.2.0" || reg.Items[0].Upper != "2.0.0-beta.1" {
		t.Fatalf("registration = %+v", reg)
	}
	leaf := reg.Items[0].Items[0]
	if leaf.CatalogEntry.PackageID != "Contoso.Utils" || !leaf.CatalogEntry.Listed || leaf.CatalogEntry.LicenseExpression != "MIT" ||
		len(leaf.CatalogEntry.DependencyGroups) != 1 || leaf.CatalogEntry.DependencyGroups[0].TargetFramework != "net8.0" ||
		leaf.CatalogEntry.DependencyGroups[0].Dependencies[0].ID != "Newtonsoft.Json" ||
		!strings.HasSuffix(leaf.PackageContent, "/nuget/dotnet/v3/flatcontainer/contoso.utils/1.2.0/contoso.utils.1.2.0.nupkg") {
		t.Fatalf("leaf = %+v", leaf)
	}
	f.expect(f.do("GET", "/nuget/dotnet/v3/registration/contoso.utils/1.10.0.json", "key-a:ro", nil), http.StatusOK)

	// Metadata the UI and scanners use
	a, _ := f.mem.FindArtifact(t.Context(), f.repo("dotnet"), "contoso.utils", "2.0.0-beta.1")
	if a.Metadata["nuget_id"] != "Contoso.Utils" || a.Metadata["purl"] != "pkg:nuget/Contoso.Utils@2.0.0-beta.1" ||
		a.Metadata["original_filename"] != "Contoso.Utils.2.0.0-beta.1.nupkg" || a.Metadata["nuget_prerelease"] != true {
		t.Fatalf("metadata = %v", a.Metadata)
	}
	if ex, _ := a.Metadata["nuget_executables"].([]any); len(ex) != 1 {
		t.Fatalf("executables = %v", a.Metadata["nuget_executables"])
	}
	if src, ok, err := scanSource(f.svc, a); !ok || err != nil || !bytes.HasPrefix(src, []byte("PK")) {
		t.Fatalf("scan source: %v %v", ok, err)
	}
}

func TestNuGetSearchAndUnlist(t *testing.T) {
	f := nugetFixture(t)
	f.expect(f.nugetPush("dotnet", "key-a:rw", nupkg(t, "Contoso.Utils", "1.0.0", nil)), http.StatusCreated)
	f.expect(f.nugetPush("dotnet", "key-a:rw", nupkg(t, "Contoso.Utils", "2.0.0-rc.1", nil)), http.StatusCreated)
	f.expect(f.nugetPush("dotnet", "key-a:rw", nupkg(t, "Fabrikam.Logging", "3.1.0", nil)), http.StatusCreated)

	type hit struct {
		ID       string
		Version  string
		Versions []struct{ Version string }
	}
	search := func(query string) (int, []hit) {
		w := f.expect(f.do("GET", "/nuget/dotnet/v3/search?"+query, "key-a:ro", nil), http.StatusOK)
		var res struct {
			TotalHits int
			Data      []hit
		}
		decodeJSON(t, w.Body.Bytes(), &res)
		return res.TotalHits, res.Data
	}
	if n, data := search("q="); n != 2 || data[0].ID != "Contoso.Utils" || data[0].Version != "1.0.0" || len(data[0].Versions) != 1 {
		t.Fatalf("all, stable only: %d %+v", n, data)
	}
	if _, data := search("q=utils&prerelease=true&semVerLevel=2.0.0"); len(data) != 1 || data[0].Version != "2.0.0-rc.1" {
		t.Fatalf("prerelease: %+v", data)
	}
	// "2.0.0-rc.1" needs a SemVer 2.0 client
	if _, data := search("q=utils&prerelease=true"); len(data) != 1 || data[0].Version != "1.0.0" {
		t.Fatalf("SemVer 1 client: %+v", data)
	}
	if n, data := search("q=packageid:fabrikam.logging"); n != 1 || data[0].ID != "Fabrikam.Logging" {
		t.Fatalf("packageid: %d %+v", n, data)
	}
	if n, _ := search("q=nothing-matches"); n != 0 {
		t.Fatal("expected no hits")
	}
	if n, data := search("q=&skip=1&take=1"); n != 2 || len(data) != 1 || data[0].ID != "Fabrikam.Logging" {
		t.Fatalf("paging: %d %+v", n, data)
	}

	// Unlist: gone from search, still restorable and shown as unlisted
	f.expect(f.do("DELETE", "/nuget/dotnet/api/v2/package/Fabrikam.Logging/3.1.0", "key-a:ro", nil), http.StatusForbidden)
	f.expect(f.do("DELETE", "/nuget/dotnet/api/v2/package/Fabrikam.Logging/3.1.0", "", nil, "X-NuGet-ApiKey", "key-a:rw"), http.StatusNoContent)
	if n, _ := search("q=fabrikam"); n != 0 {
		t.Fatal("unlisted package still in search")
	}
	f.expect(f.do("GET", "/nuget/dotnet/v3/flatcontainer/fabrikam.logging/3.1.0/fabrikam.logging.3.1.0.nupkg", "key-a:ro", nil), http.StatusOK)
	w := f.expect(f.do("GET", "/nuget/dotnet/v3/registration/fabrikam.logging/index.json", "key-a:ro", nil), http.StatusOK)
	if !strings.Contains(w.Body.String(), `"listed":false`) {
		t.Fatalf("registration does not show unlisted: %s", w.Body.String())
	}
	f.expect(f.do("POST", "/nuget/dotnet/api/v2/package/fabrikam.logging/3.1.0", "key-a:rw", nil), http.StatusNoContent)
	if n, _ := search("q=fabrikam"); n != 1 {
		t.Fatal("relisted package not in search")
	}
	f.expect(f.do("DELETE", "/nuget/dotnet/api/v2/package/fabrikam.logging/9.0.0", "key-a:rw", nil), http.StatusNotFound)
}

func TestNuGetRefusals(t *testing.T) {
	f := nugetFixture(t)
	f.expect(f.nugetPush("dotnet", "key-a:rw", nupkg(t, "Contoso.Utils", "1.0.0", nil)), http.StatusCreated)

	// Not a package, no manifest, path traversal in the archive
	f.expect(f.nugetPush("dotnet", "key-a:rw", []byte("not a zip")), http.StatusBadRequest)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("lib/a.dll")
	_, _ = w.Write([]byte("MZ"))
	_ = zw.Close()
	f.expect(f.nugetPush("dotnet", "key-a:rw", buf.Bytes()), http.StatusBadRequest)
	f.expect(f.nugetPush("dotnet", "key-a:rw", nupkg(t, "Evil", "1.0.0", map[string]string{"../../evil.ps1": "x"})), http.StatusBadRequest)
	// A raw (non-multipart) body
	f.expect(f.do(http.MethodPut, "/nuget/dotnet/api/v2/package", "key-a:rw", bytes.NewReader(nupkg(t, "X", "1.0.0", nil))), http.StatusBadRequest)

	// Download policy
	f.blocked["contoso.utils@1.0.0"] = true
	rec := f.expect(f.do("GET", "/nuget/dotnet/v3/flatcontainer/contoso.utils/1.0.0/contoso.utils.1.0.0.nupkg", "key-a:ro", nil), http.StatusForbidden)
	if rec.Header().Get("X-SecureStor-Policy") != "blocked" || !strings.Contains(rec.Body.String(), "critical") {
		t.Fatalf("blocked download: %s", rec.Body.String())
	}
	// Metadata stays readable so clients can report the block
	f.expect(f.do("GET", "/nuget/dotnet/v3/flatcontainer/contoso.utils/1.0.0/contoso.utils.nuspec", "key-a:ro", nil), http.StatusOK)

	// Other tenants see their own repository of the same name
	f.expect(f.do("GET", "/nuget/dotnet/v3/flatcontainer/contoso.utils/index.json", "key-b:rw", nil), http.StatusNotFound)
	// Wrong format
	f.expect(f.do("GET", "/nuget/py/v3/index.json", "key-a:ro", nil), http.StatusNotFound)
	// Unauthenticated reads are challenged
	rec = f.expect(f.do("GET", "/nuget/dotnet/v3/index.json", "", nil), http.StatusUnauthorized)
	if !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatal("no Basic challenge")
	}
}

func TestNuGetRemoteRepository(t *testing.T) {
	f := nugetFixture(t)
	remote := &fakeRemote{}
	f.svc.Remote = remote

	// The service index is ours, without a push endpoint
	w := f.expect(f.do("GET", "/nuget/nuget-org/v3/index.json", "key-a:ro", nil), http.StatusOK)
	if strings.Contains(w.Body.String(), "PackagePublish") || !strings.Contains(w.Body.String(), "/nuget/nuget-org/v3/flatcontainer/") {
		t.Fatalf("remote service index: %s", w.Body.String())
	}
	for url, want := range map[string]string{
		"/nuget/nuget-org/v3/flatcontainer/Newtonsoft.Json/index.json":                          "v3/flatcontainer/newtonsoft.json/index.json",
		"/nuget/nuget-org/v3/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg": "v3/flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg",
		"/nuget/nuget-org/v3/registration/newtonsoft.json/index.json":                           "v3/registration/newtonsoft.json/index.json",
		"/nuget/nuget-org/v3/search?q=json":                                                     "v3/search",
	} {
		remote.calls = nil
		f.expect(f.do("GET", url, "key-a:ro", nil), http.StatusOK)
		if len(remote.calls) != 1 || remote.calls[0].path != want || remote.calls[0].mount != "/nuget/nuget-org" || remote.calls[0].format != "nuget" {
			t.Errorf("%s: calls %+v, want path %s", url, remote.calls, want)
		}
	}
	f.expect(f.nugetPush("nuget-org", "key-a:rw", nupkg(t, "X", "1.0.0", nil)), http.StatusMethodNotAllowed)
	f.expect(f.do("GET", "/nuget/nuget-org/v3/catalog0/index.json", "key-a:ro", nil), http.StatusNotFound)
}

func TestNuGetVirtualRepository(t *testing.T) {
	f := nugetFixture(t)
	remote := &fakeRemote{}
	f.svc.Remote = remote
	all := &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "nuget-all", Type: "nuget", RepositoryType: "virtual"}
	f.mem.repos = append(f.mem.repos, all)
	f.svc.Virtual = &fakeVirtual{
		members: map[uuid.UUID][]*models.Repository{all.ID: {f.repo("dotnet"), f.repo("nuget-org")}},
		deploy:  map[uuid.UUID]*models.Repository{all.ID: f.repo("dotnet")},
	}
	f.svc.Backend = WithVirtual(f.mem)

	// Pushes go to the deploy repository
	f.expect(f.nugetPush("nuget-all", "key-a:rw", nupkg(t, "Contoso.Utils", "1.0.0", nil)), http.StatusCreated)
	if _, err := f.mem.FindArtifact(t.Context(), f.repo("dotnet"), "contoso.utils", "1.0.0"); err != nil {
		t.Fatal("push did not reach the deploy repository")
	}
	// Hosted packages are answered locally (a public package of the same
	// name cannot shadow them), everything else by the remote member
	f.expect(f.do("GET", "/nuget/nuget-all/v3/flatcontainer/contoso.utils/index.json", "key-a:ro", nil), http.StatusOK)
	f.expect(f.do("GET", "/nuget/nuget-all/v3/flatcontainer/contoso.utils/1.0.0/contoso.utils.1.0.0.nupkg", "key-a:ro", nil), http.StatusOK)
	f.expect(f.do("GET", "/nuget/nuget-all/v3/search?q=contoso", "key-a:ro", nil), http.StatusOK)
	if len(remote.calls) != 0 {
		t.Fatalf("hosted package went to the remote: %+v", remote.calls)
	}
	w := f.expect(f.do("GET", "/nuget/nuget-all/v3/flatcontainer/newtonsoft.json/index.json", "key-a:ro", nil), http.StatusOK)
	if w.Body.String() != "from upstream" || len(remote.calls) != 1 || remote.calls[0].mount != "/nuget/nuget-all" {
		t.Fatalf("remote fallback: %q %+v", w.Body.String(), remote.calls)
	}
	f.expect(f.do("GET", "/nuget/nuget-all/v3/search?q=newtonsoft", "key-a:ro", nil), http.StatusOK)
	if len(remote.calls) != 2 || remote.calls[1].path != "v3/search" {
		t.Fatalf("search fallback: %+v", remote.calls)
	}
}
