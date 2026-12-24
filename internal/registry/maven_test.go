package registry

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/artifactdata"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/storage"
)

// mavenFixture has "libs" and "libs2" (hosted), "central" (remote) and the
// virtual repository "all" = [libs2, libs, central]. upload stores a file as
// the REST API does, encrypted or not.
func mavenFixture(t *testing.T) (f *fixture, remote *fakeRemote, upload func(repo, path, version, content string, encrypted bool)) {
	f, remote = remoteFixture(t)
	add := func(name, rt string) *models.Repository {
		r := &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: name, Type: "maven", RepositoryType: rt}
		f.mem.repos = append(f.mem.repos, r)
		return r
	}
	libs2, all := add("libs2", "local"), add("all", "virtual")
	f.svc.Virtual = &fakeVirtual{members: map[uuid.UUID][]*models.Repository{all.ID: {libs2, f.repo("libs"), f.repo("central")}}}

	blobs, err := storage.NewBlobStorage(storage.StorageConfig{BasePath: t.TempDir(), DataShards: 4, ParityShards: 2})
	if err != nil {
		t.Fatal(err)
	}
	f.svc.Backend = WithVirtual(&blobBackend{memBackend: f.mem, blobs: blobs})
	keys := encrypt.NewEncryptionService(encrypt.NewMockKMSClient())
	f.svc.OpenUpload = func(ctx context.Context, a *models.Artifact) (Blob, error) {
		return (&artifactdata.Store{Blobs: blobs, Encryption: keys, KMSKeyID: "k"}).Open(ctx, a)
	}
	return f, remote, func(repo, path, version, content string, encrypted bool) {
		t.Helper()
		r := f.repo(repo)
		store := &artifactdata.Store{Blobs: blobs, Encrypt: encrypted, Encryption: keys, KMSKeyID: "k"}
		st, err := store.Write(context.Background(), r.TenantID, r.ID, uuid.NewString(), strings.NewReader(content), uuid.New())
		if err != nil {
			t.Fatal(err)
		}
		a := &models.Artifact{Name: path, Version: version, Type: "maven", RepositoryID: r.ID, TenantID: r.TenantID}
		st.Apply(a)
		if err := f.mem.CreateArtifact(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *fixture) mavenGet(path string, status int) string {
	f.t.Helper()
	return f.expect(f.do(http.MethodGet, "/maven/"+path, "key-a:ro", nil), status).Body.String()
}

func TestMavenHostedFiles(t *testing.T) {
	f, remote, upload := mavenFixture(t)
	dir := "com/acme/core/1.0.0/"
	upload("libs", dir+"core-1.0.0.jar", "1.0.0", "jar bytes", true)
	upload("libs", dir+"core-1.0.0.pom", "1.0.0", "<project/>", false)

	if got := f.mavenGet("libs/"+dir+"core-1.0.0.jar", http.StatusOK); got != "jar bytes" {
		t.Errorf("encrypted jar: %q", got)
	}
	if got := f.mavenGet("libs/"+dir+"core-1.0.0.pom", http.StatusOK); got != "<project/>" {
		t.Errorf("pom: %q", got)
	}
	for ext, want := range map[string]string{
		"md5":    "b0136f9ebbab9987c4580ebb0e34bb64",
		"sha1":   "01c56e3ae46c962debe4976038d5ba38d1e61ef7",
		"sha256": "fba6a4ac61e440c7309ae013e5c5c7ac0a9000c8a3bab7def760b499d587b1d0",
		"sha512": "29e1467e4d10fbfc5904c8cad0b6095c72f9b0b2742d593b596306172f96ef28071b4290550a6e56e4831316f750a62d93b3764c79ed680177f11d11b5350951",
	} {
		if got := f.mavenGet("libs/"+dir+"core-1.0.0.jar."+ext, http.StatusOK); got != want {
			t.Errorf("%s: %q", ext, got)
		}
	}
	head := f.expect(f.do(http.MethodHead, "/maven/libs/"+dir+"core-1.0.0.jar", "key-a:ro", nil), http.StatusOK)
	if head.Header().Get("Content-Length") != "9" || head.Body.Len() != 0 {
		t.Errorf("HEAD: %v, %d bytes", head.Header(), head.Body.Len())
	}

	// Only what is there, only with credentials, only for the own tenant
	for _, p := range []string{"libs/", "libs/com/acme/core/", "libs/" + dir + "core-1.0.0-sources.jar", "libs/" + dir + "core-1.0.0-sources.jar.sha1", "libs/com/other/maven-metadata.xml", "libs/maven-metadata.xml"} {
		f.mavenGet(p, http.StatusNotFound)
	}
	f.expect(f.do(http.MethodGet, "/maven/libs/"+dir+"core-1.0.0.jar", "", nil), http.StatusUnauthorized)
	f.expect(f.do(http.MethodGet, "/maven/libs/"+dir+"core-1.0.0.jar", "key-b:rw", nil), http.StatusNotFound)

	f.blocked[dir+"core-1.0.0.jar@1.0.0"] = true
	f.mavenGet("libs/"+dir+"core-1.0.0.jar", http.StatusForbidden)
	f.mavenGet("libs/"+dir+"core-1.0.0.pom", http.StatusOK)
	if len(remote.calls) != 0 {
		t.Errorf("a hosted repository asked upstream: %+v", remote.calls)
	}
}

func TestMavenMetadata(t *testing.T) {
	f, _, upload := mavenFixture(t)
	for _, v := range []string{"1.10.0", "1.9.0", "2.0.0-rc1"} {
		upload("libs", "com/acme/core/"+v+"/core-"+v+".pom", v, "<project/>", false)
	}
	snap := "com/acme/core/2.1-SNAPSHOT/core-2.1-"
	for _, n := range []string{"20260101.120000-1.jar", "20260101.120000-1.pom", "20260102.080000-2.jar", "20260102.080000-2-sources.jar"} {
		upload("libs", snap+n, "2.1-SNAPSHOT", n, false)
	}
	upload("libs", "com/acme/core-extra/9.0/core-extra-9.0.pom", "9.0", "<project/>", false) // another artifact

	doc := f.mavenGet("libs/com/acme/core/maven-metadata.xml", http.StatusOK)
	for _, want := range []string{"<groupId>com.acme</groupId>", "<artifactId>core</artifactId>", "<latest>2.1-SNAPSHOT</latest>", "<release>2.0.0-rc1</release>"} {
		if !strings.Contains(doc, want) {
			t.Errorf("missing %s in\n%s", want, doc)
		}
	}
	order := []string{"<version>1.9.0<", "<version>1.10.0<", "<version>2.0.0-rc1<", "<version>2.1-SNAPSHOT<"}
	for i, last := 0, -1; i < len(order); i++ {
		at := strings.Index(doc, order[i])
		if at <= last {
			t.Fatalf("versions out of order:\n%s", doc)
		}
		last = at
	}
	if strings.Contains(doc, "<version>9.0<") {
		t.Errorf("another artifact's version:\n%s", doc)
	}
	sum := strings.TrimPrefix(sha256Digest([]byte(doc)), "sha256:")
	if got := f.mavenGet("libs/com/acme/core/maven-metadata.xml.sha256", http.StatusOK); got != sum {
		t.Errorf("metadata checksum %s, want %s", got, sum)
	}

	doc = strings.Join(strings.Fields(f.mavenGet("libs/com/acme/core/2.1-SNAPSHOT/maven-metadata.xml", http.StatusOK)), "")
	for _, want := range []string{
		"<version>2.1-SNAPSHOT</version>",
		"<timestamp>20260102.080000</timestamp><buildNumber>2</buildNumber>",
		"<extension>jar</extension><value>2.1-20260102.080000-2</value>",
		"<extension>pom</extension><value>2.1-20260101.120000-1</value>", // newest build that has one
		"<classifier>sources</classifier><extension>jar</extension><value>2.1-20260102.080000-2</value>",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("missing %s in\n%s", want, doc)
		}
	}
}

func TestMavenVirtualRepository(t *testing.T) {
	f, remote, upload := mavenFixture(t)
	p := "com/acme/core/1.0.0/core-1.0.0.jar"
	upload("libs", p, "1.0.0", "from libs", true)
	upload("libs2", p, "1.0.0", "from libs2", true)
	upload("libs", "com/acme/core/1.1.0/core-1.1.0.jar", "1.1.0", "only libs", false)

	if got := f.mavenGet("all/"+p, http.StatusOK); got != "from libs2" {
		t.Errorf("first member wins: %q", got)
	}
	if doc := f.mavenGet("all/com/acme/core/maven-metadata.xml", http.StatusOK); !strings.Contains(doc, "<version>1.1.0<") || strings.Count(doc, "<version>1.0.0<") != 1 {
		t.Errorf("merged versions:\n%s", doc)
	}
	if len(remote.calls) != 0 {
		t.Fatalf("own artifacts were looked up upstream: %+v", remote.calls)
	}
	// What no hosted member has comes from Maven Central
	if got := f.mavenGet("all/org/slf4j/slf4j-api/maven-metadata.xml", http.StatusOK); got != "from upstream" || len(remote.calls) != 1 {
		t.Errorf("remote member: %q, %+v", got, remote.calls)
	}
}
