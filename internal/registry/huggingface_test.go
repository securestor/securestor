package registry

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
)

func hfFixture(t *testing.T) *fixture {
	f := newFixture(t)
	f.mem.repos = append(f.mem.repos,
		&models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "ml", Type: hfModel, RepositoryType: "local"},
		&models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "data", Type: hfDataset, RepositoryType: "local"},
		&models.Repository{ID: uuid.New(), TenantID: f.tenantB, Name: "ml", Type: hfModel, RepositoryType: "local"},
	)
	f.svc.RegisterHuggingFace(f.router)
	return f
}

func (f *fixture) hf(method, path, key, body string, headers ...string) *httptest.ResponseRecorder {
	if key != "" {
		headers = append(headers, "Authorization", "Bearer "+key)
	}
	return f.do(method, "/hf/"+path, "", strings.NewReader(body), headers...)
}

func (f *fixture) hfGet(path string, out any) {
	f.t.Helper()
	if err := json.Unmarshal(f.expect(f.hf("GET", path, "key-a:ro", ""), 200).Body.Bytes(), out); err != nil {
		f.t.Fatal(err)
	}
}

func hfLine(key string, value map[string]any) string {
	b, _ := json.Marshal(map[string]any{"key": key, "value": value})
	return string(b) + "\n"
}

func hfText64(path, text string) string {
	return hfLine("file", map[string]any{"path": path, "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(text))})
}

func (f *fixture) hfCommit(name, branch string, status int, lines ...string) string {
	f.t.Helper()
	body := hfLine("header", map[string]any{"summary": "change", "description": ""}) + strings.Join(lines, "")
	w := f.expect(f.hf("POST", "ml/api/models/"+name+"/commit/"+url.PathEscape(branch), "key-a:rw", body), status)
	var out struct{ CommitOid, CommitURL string }
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if status == 200 && !strings.HasSuffix(out.CommitURL, "/hf/ml/"+name+"/commit/"+out.CommitOid) {
		f.t.Errorf("commit = %s", w.Body)
	}
	return out.CommitOid
}

// hfLarge uploads a large file and returns its line in the commit.
func (f *fixture) hfLarge(name, path, content string) string {
	f.t.Helper()
	oid := strings.TrimPrefix(sha256Digest([]byte(content)), "sha256:")
	href := f.hfBatch(name, oid, len(content))
	if href != "" {
		f.expect(f.do("PUT", href, "", strings.NewReader(content)), 200)
	}
	return hfLine("lfsFile", map[string]any{"path": path, "algo": "sha256", "oid": oid, "size": len(content)})
}

// hfBatch asks where to send a file; the answer is empty when it is there.
func (f *fixture) hfBatch(name, oid string, size int) string {
	f.t.Helper()
	w := f.expect(f.hf("POST", "ml/"+name+".git/info/lfs/objects/batch", "key-a:rw", fmt.Sprintf(`{"operation":"upload","objects":[{"oid":%q,"size":%d}]}`, oid, size)), 200)
	var out struct {
		Objects []struct {
			Error   struct{ Message string }
			Actions struct{ Upload struct{ Href string } }
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Objects) != 1 {
		f.t.Fatalf("batch = %s", w.Body)
	}
	if msg := out.Objects[0].Error.Message; msg != "" {
		return "error: " + msg
	}
	return strings.TrimPrefix(out.Objects[0].Actions.Upload.Href, "http://example.com")
}

const hfReadme = "---\nlicense: apache-2.0\npipeline_tag: text-classification\ntags: [a, b]\n---\n# Card\n"

func (f *fixture) hfFirst() string {
	f.t.Helper()
	return f.hfCommit("acme/m", "main", 200, f.hfLarge("acme/m", "model.safetensors", "weights"), hfText64("README.md", hfReadme), hfText64("tok/vocab ü.txt", "a"))
}

func TestHuggingFaceUploadAndDownload(t *testing.T) {
	f := hfFixture(t)
	f.svc.Sealer = testSealer()
	id := f.hfFirst()
	if len(f.scanned) != 1 || f.scanned[0].Name != "acme/m" || f.scanned[0].Version != id || f.scanned[0].Metadata["license"] != "apache-2.0" {
		t.Fatalf("scanned = %+v", f.scanned)
	}
	if left, _ := os.ReadDir(f.svc.UploadDir); len(left) != 0 {
		t.Errorf("%d uploaded files are left", len(left))
	}

	for file, want := range map[string]struct{ body, etag string }{
		"model.safetensors":        {"weights", strings.TrimPrefix(sha256Digest([]byte("weights")), "sha256:")},
		"tok/vocab%20%C3%BC.txt":   {"a", "2e65efe2a145dda7ee51d1741299f848e5bf752e"}, // git hash-object
		"tok%2Fvocab%20%C3%BC.txt": {"a", "2e65efe2a145dda7ee51d1741299f848e5bf752e"},
	} {
		for _, rev := range []string{"main", id, id[:8]} {
			w := f.expect(f.hf("GET", "ml/acme/m/resolve/"+rev+"/"+file, "key-a:ro", ""), 200)
			if w.Body.String() != want.body || w.Header().Get("ETag") != `"`+want.etag+`"` || w.Header().Get("X-Repo-Commit") != id {
				t.Errorf("%s at %s = %q, %v", file, rev, w.Body, w.Header())
			}
		}
	}
	w := f.expect(f.hf("HEAD", "ml/acme/m/resolve/main/model.safetensors", "key-a:ro", ""), 200)
	if w.Header().Get("Content-Length") != "7" || w.Body.Len() != 0 {
		t.Errorf("HEAD = %v", w.Header())
	}
	if w := f.expect(f.hf("GET", "ml/acme/m/resolve/main/model.safetensors", "key-a:ro", "", "Range", "bytes=2-3"), 206); w.Body.String() != "ig" {
		t.Errorf("range = %q", w.Body)
	}

	var info struct {
		ID, SHA, PipelineTag string
		Pipeline             string `json:"pipeline_tag"`
		CardData             map[string]any
		Siblings             []struct {
			RFilename string
			Size      int64
			LFS       *struct{ SHA256 string }
		}
	}
	f.hfGet("ml/api/models/acme/m/revision/main?blobs=true", &info)
	if info.ID != "acme/m" || info.SHA != id || info.Pipeline != "text-classification" || info.CardData["license"] != "apache-2.0" ||
		len(info.Siblings) != 3 || info.Siblings[1].RFilename != "model.safetensors" || info.Siblings[1].LFS == nil || info.Siblings[0].LFS != nil {
		t.Errorf("info = %+v", info)
	}
	var tree []struct{ Type, Path string }
	f.hfGet("ml/api/models/acme/m/tree/main", &tree)
	if fmt.Sprint(tree) != "[{directory tok} {file README.md} {file model.safetensors}]" {
		t.Errorf("tree = %v", tree)
	}
	f.hfGet("ml/api/models/acme/m/tree/main?recursive=true", &tree)
	if len(tree) != 4 {
		t.Errorf("tree = %v", tree)
	}
	f.hfGet("ml/api/models/acme/m/tree/main/tok", &tree)
	if fmt.Sprint(tree) != "[{file tok/vocab ü.txt}]" {
		t.Errorf("tree = %v", tree)
	}
	w = f.expect(f.hf("POST", "ml/api/models/acme/m/paths-info/main", "key-a:ro", "paths=tok&paths=README.md&paths=no", "Content-Type", "application/x-www-form-urlencoded"), 200)
	if err := json.Unmarshal(w.Body.Bytes(), &tree); err != nil || len(tree) != 2 {
		t.Errorf("paths = %s", w.Body)
	}
	var list []struct{ ID string }
	f.hfGet("ml/api/models?search=M&author=acme", &list)
	if len(list) != 1 || list[0].ID != "acme/m" {
		t.Errorf("list = %v", list)
	}
	f.hfGet("ml/api/models?search=other", &list)
	if len(list) != 0 {
		t.Errorf("list = %v", list)
	}

	// Scans and the web interface see the commit as one tar file
	want := map[string]string{"README.md": hfReadme, "model.safetensors": "weights", "tok/vocab ü.txt": "a"}
	data, ok, err := scanSource(f.svc, f.scanned[0])
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	content, packed, ok, err := f.svc.OpenContent(t.Context(), f.scanned[0])
	if err != nil || !ok || !packed || content.Size() != int64(len(data)) {
		t.Fatal(packed, ok, err)
	}
	defer content.Close()
	part := make([]byte, 700)
	if _, err := content.ReadAt(part, 300); err != nil || !bytes.Equal(part, data[300:1000]) {
		t.Errorf("a part of the tar differs: %v", err)
	}
	got := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		got[h.Name] = string(b)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("tar = %v", got)
	}
}

// Another commit stores only what changed.
func TestHuggingFaceHistory(t *testing.T) {
	f := hfFixture(t)
	first := f.hfFirst()
	var pre struct {
		Files []struct{ Path, UploadMode, OID string }
	}
	sample := base64.StdEncoding.EncodeToString([]byte("text ü")[:6]) // the last character is cut off
	w := f.expect(f.hf("POST", "ml/api/models/acme/m/preupload/main", "key-a:rw", fmt.Sprintf(
		`{"files":[{"path":"README.md","sample":%q,"size":9},{"path":"model.safetensors","sample":"AAE=","size":2},{"path":"big.txt","sample":%q,"size":9000000}]}`, sample, sample)), 200)
	if err := json.Unmarshal(w.Body.Bytes(), &pre); err != nil || len(pre.Files) != 3 || pre.Files[0].UploadMode != "regular" || pre.Files[0].OID != gitOID([]byte(hfReadme)) ||
		pre.Files[1].UploadMode != "lfs" || pre.Files[1].OID != strings.TrimPrefix(sha256Digest([]byte("weights")), "sha256:") || pre.Files[2].UploadMode != "lfs" || pre.Files[2].OID != "" {
		t.Errorf("preupload = %s", w.Body)
	}

	blobs := len(f.mem.blobs)
	second := f.hfCommit("acme/m", "main", 200, hfText64("config.json", "{}"), hfLine("deletedFolder", map[string]any{"path": "tok/"}))
	if n := len(f.mem.blobs) - blobs; n != 2 { // the file and the list of files
		t.Errorf("%d new blobs", n)
	}
	if again := f.hfCommit("acme/m", "main", 200, hfText64("config.json", "{}")); again != second || len(f.scanned) != 2 {
		t.Errorf("an unchanged upload made commit %s, %d scans", again, len(f.scanned))
	}
	f.expect(f.hf("GET", "ml/acme/m/resolve/main/tok/vocab%20%C3%BC.txt", "key-a:ro", ""), 404)
	f.expect(f.hf("GET", "ml/acme/m/resolve/"+first+"/tok/vocab%20%C3%BC.txt", "key-a:ro", ""), 200)

	// Branches and tags
	f.expect(f.hf("POST", "ml/api/models/acme/m/tag/"+first, "key-a:rw", `{"tag":"v1"}`), 200)
	f.expect(f.hf("POST", "ml/api/models/acme/m/tag/main", "key-a:rw", `{"tag":"v1"}`), 409)
	f.expect(f.hf("POST", "ml/api/models/acme/m/branch/dev%2Fx", "key-a:rw", `{"startingPoint":"v1"}`), 200)
	f.expect(f.hf("POST", "ml/api/models/acme/m/branch/v1", "key-a:rw", ``), 409)
	third := f.hfCommit("acme/m", "dev/x", 200, hfText64("dev.txt", "x"))
	type named struct{ Name, TargetCommit string }
	var refs struct{ Branches, Tags []named }
	f.hfGet("ml/api/models/acme/m/refs", &refs)
	if fmt.Sprint(refs.Branches, refs.Tags) != fmt.Sprint([]named{{"dev/x", third}, {"main", second}}, []named{{"v1", first}}) {
		t.Errorf("refs = %+v", refs)
	}
	log := func(rev string) string {
		var out []struct{ ID string }
		f.hfGet("ml/api/models/acme/m/commits/"+rev, &out)
		return fmt.Sprint(out)
	}
	if got, want := log("dev%2Fx"), fmt.Sprintf("[{%s} {%s}]", third, first); got != want {
		t.Errorf("log = %s, want %s", got, want)
	}
	fourth := f.hfCommit("acme/m", "main", 200, hfText64("config.json", "{ }"))
	if got, want := log("main"), fmt.Sprintf("[{%s} {%s} {%s}]", fourth, second, first); got != want {
		t.Errorf("log = %s, want %s", got, want)
	}

	// A deleted commit leaves the branch at the one before, and a gap in the history
	del := func(id string) {
		t.Helper()
		a, err := f.mem.FindArtifact(t.Context(), f.mem.repos[4], "acme/m", id)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.mem.DeleteArtifact(t.Context(), a); err != nil {
			t.Fatal(err)
		}
	}
	del(second)
	if got, want := log("main"), fmt.Sprintf("[{%s} {%s}]", fourth, first); got != want {
		t.Errorf("log = %s, want %s", got, want)
	}
	del(fourth)
	if got, want := log("main"), fmt.Sprintf("[{%s}]", first); got != want {
		t.Errorf("log = %s, want %s", got, want)
	}

	f.expect(f.hf("DELETE", "ml/api/models/acme/m/branch/main", "key-a:rw", ""), 400)
	f.expect(f.hf("DELETE", "ml/api/models/acme/m/branch/dev%2Fx", "key-a:rw", ""), 200)
	f.expect(f.hf("DELETE", "ml/api/models/acme/m/tag/v1", "key-a:rw", ""), 200)
	f.expect(f.hf("DELETE", "ml/api/models/acme/m/tag/v1", "key-a:rw", ""), 404)
	f.hfGet("ml/api/models/acme/m/refs", &refs)
	if len(refs.Branches) != 1 || len(refs.Tags) != 0 {
		t.Errorf("refs = %+v", refs)
	}
	f.expect(f.hf("GET", "ml/acme/m/resolve/"+third+"/dev.txt", "key-a:ro", ""), 200) // the commit stays
}

func TestHuggingFaceRefusals(t *testing.T) {
	f := hfFixture(t)
	first := f.hfFirst()
	header := func(parent string) string {
		return hfLine("header", map[string]any{"summary": "x", "parentCommit": parent}) + hfText64("a", "b")
	}
	for name, c := range map[string]struct {
		w      *httptest.ResponseRecorder
		status int
		code   string
		text   string
	}{
		"no key":            {f.hf("GET", "ml/api/models/acme/m", "", ""), 401, "", "authentication"},
		"wrong key":         {f.hf("GET", "ml/api/models/acme/m", "wrong:key", ""), 401, "", "Invalid credentials in Authorization header"},
		"read key":          {f.hf("POST", "ml/api/models/acme/m/commit/main", "key-a:ro", header("")), 403, "", "publishing"},
		"read key, file":    {f.hf("POST", "ml/acme/m.git/info/lfs/objects/batch", "key-a:ro", "{}"), 403, "", "publishing"},
		"other tenant":      {f.hf("GET", "ml/acme/m/resolve/main/README.md", "key-b:rw", ""), 404, "RepoNotFound", ""},
		"dataset in models": {f.hf("GET", "ml/api/datasets/acme/m", "key-a:ro", ""), 404, "RepoNotFound", "dataset repository"},
		"no model":          {f.hf("GET", "ml/api/models/acme/no", "key-a:ro", ""), 404, "RepoNotFound", ""},
		"no revision":       {f.hf("GET", "ml/api/models/acme/m/revision/no", "key-a:ro", ""), 404, "RevisionNotFound", ""},
		"no file":           {f.hf("GET", "ml/acme/m/resolve/main/no", "key-a:ro", ""), 404, "EntryNotFound", ""},
		"no branch":         {f.hf("POST", "ml/api/models/acme/m/commit/no", "key-a:rw", header("")), 404, "RevisionNotFound", ""},
		"pull request":      {f.hf("POST", "ml/api/models/acme/m/commit/main?create_pr=1", "key-a:rw", header("")), 400, "", "pull requests"},
		"old parent":        {f.hf("POST", "ml/api/models/acme/m/commit/main", "key-a:rw", header("00")), 412, "", ""},
		"path":              {f.hf("POST", "ml/api/models/acme/m/commit/main", "key-a:rw", hfText64("../a", "b")), 400, "", "invalid file name"},
		"file and folder":   {f.hf("POST", "ml/api/models/acme/m/commit/main", "key-a:rw", hfText64("README.md/a", "b")), 400, "", "both"},
		"nothing left":      {f.hf("POST", "ml/api/models/acme/n/commit/main", "key-a:rw", hfLine("header", nil)), 400, "", "no files"},
		"not uploaded":      {f.hf("POST", "ml/api/models/acme/m/commit/main", "key-a:rw", hfLine("lfsFile", map[string]any{"path": "a", "oid": strings.Repeat("0", 64)})), 400, "", "not uploaded"},
		"not JSON":          {f.hf("POST", "ml/api/models/acme/m/commit/main", "key-a:rw", "x\n"), 400, "", "JSON"},
		"unknown change":    {f.hf("POST", "ml/api/models/acme/m/commit/main", "key-a:rw", hfLine("rename", map[string]any{"path": "a"})), 400, "", "rename"},
		"create again":      {f.hf("POST", "ml/api/repos/create", "key-a:rw", `{"name":"m","organization":"acme"}`), 409, "", "already"},
		"space":             {f.hf("POST", "ml/api/repos/create", "key-a:rw", `{"name":"m","organization":"acme","type":"space"}`), 400, "", "not a space"},
		"bad name":          {f.hf("POST", "ml/api/repos/create", "key-a:rw", `{"name":"..","organization":"acme"}`), 400, "", "invalid name"},
		"delete":            {f.hf("DELETE", "ml/api/repos/delete", "key-a:rw", `{"name":"m"}`), 405, "", "web interface"},
		"xet":               {f.hf("GET", "ml/api/models/acme/m/xet-write-token/main", "key-a:rw", ""), 400, "", "HF_HUB_DISABLE_XET=1"},
		"card":              {f.hf("POST", "ml/api/validate-yaml", "key-a:rw", `{"content":"---\na: [\n---\n","repoType":"model"}`), 400, "", "errors"},
		"unknown upload":    {f.do("PUT", "/hf/ml/lfs/"+uuid.NewString(), "", strings.NewReader("x")), 404, "", "unknown upload"},
		"upload of a path":  {f.do("PUT", "/hf/ml/lfs/..%2Fx", "", strings.NewReader("x")), 404, "", "unknown upload"},
	} {
		if c.w.Code != c.status || c.w.Header().Get("X-Error-Code") != c.code || !strings.Contains(c.w.Body.String(), c.text) {
			t.Errorf("%s: %d %q %s", name, c.w.Code, c.w.Header().Get("X-Error-Code"), c.w.Body)
		}
	}
	if len(f.scanned) != 1 || len(f.mem.artifacts) != 1 {
		t.Error("a refused request changed something")
	}
	// A model without an owner gets that of the user, as on the Hub
	if w := f.expect(f.hf("POST", "ml/api/repos/create", "key-a:rw", `{"name":"solo","organization":null}`), 200); !strings.Contains(w.Body.String(), `/hf/ml/alice/solo"`) {
		t.Errorf("create = %s", w.Body)
	}

	f.blocked["acme/m@"+first] = true
	for _, rev := range []string{"main", first} {
		w := f.expect(f.hf("HEAD", "ml/acme/m/resolve/"+rev+"/README.md", "key-a:ro", ""), 403)
		if !strings.Contains(w.Header().Get("X-Error-Message"), "2 critical vulnerabilities") {
			t.Errorf("headers = %v", w.Header())
		}
	}
	f.hfGet("ml/api/models/acme/m", &struct{}{})
}

// The address for a large file needs no key, so it must allow nothing but that file.
func TestHuggingFaceUploadAddress(t *testing.T) {
	f := hfFixture(t)
	oid := strings.TrimPrefix(sha256Digest([]byte("weights")), "sha256:")
	href := f.hfBatch("acme/m", oid, 7)
	for _, other := range []string{"weightz", "weight", "weights and more"} {
		f.expect(f.do("PUT", href, "", strings.NewReader(other)), 400)
	}
	if len(f.mem.blobs) != 0 {
		t.Fatal("another file was stored")
	}
	if got := f.hfBatch("acme/m", oid, 2<<20); !strings.Contains(got, "REGISTRY_MAX_BLOB_MB") {
		t.Errorf("too large: %s", got)
	}
	f.svc.TenantStatus = func(context.Context, uuid.UUID) (string, error) { return "suspended", nil }
	f.expect(f.do("PUT", href, "", strings.NewReader("weights")), 403)
	f.svc.TenantStatus = nil
	f.expect(f.do("PUT", href, "", strings.NewReader("weights")), 200)
	f.expect(f.do("PUT", href, "", strings.NewReader("weights")), 404) // once
	if got := f.hfBatch("acme/m", oid, 7); got != "" {
		t.Errorf("a stored file is sent again to %s", got)
	}

	old := uuid.NewString()
	if err := f.svc.uploads().Create(t.Context(), old, uploadSession{TenantID: f.tenantA, Created: time.Now().Add(-25 * time.Hour), SHA256: oid, Size: 7}); err != nil {
		t.Fatal(err)
	}
	f.expect(f.do("PUT", "/hf/ml/lfs/"+old, "", strings.NewReader("weights")), 404)
	// Nor is it a way into a Docker upload
	docker := uuid.NewString()
	if err := f.svc.uploads().Create(t.Context(), docker, uploadSession{TenantID: f.tenantA, RepoID: f.mem.repos[0].ID, Created: time.Now()}); err != nil {
		t.Fatal(err)
	}
	f.expect(f.do("PUT", "/hf/ml/lfs/"+docker, "", strings.NewReader("")), 404)
}

// The size limit of a scan applies before the commit is made.
func TestHuggingFaceTotalSize(t *testing.T) {
	f := hfFixture(t)
	f.svc.MaxBlobBytes = 10
	var lines []string
	for i := range 9 {
		lines = append(lines, f.hfLarge("acme/m", fmt.Sprintf("%d.bin", i), fmt.Sprintf("123456789%d", i)))
	}
	f.svc.MaxBlobBytes = 10
	f.hfCommit("acme/m", "main", 413, lines...)
	f.hfCommit("acme/m", "main", 200, lines[:8]...)
}

func TestHFCard(t *testing.T) {
	for text, want := range map[string]string{
		hfReadme:                               "apache-2.0",
		"\ufeff---\r\nlicense: mit\r\n---\r\n": "mit",
		"---\nlicense: [mit, bsd]\n---\n":      "mit, bsd",
		"---\nlicense: 1\n---\n":               "",
		"---\n---\n":                           "",
		"# No metadata\n---\nlicense: x\n":     "",
		"---\nlicense: x\n":                    "",
		"---\nlicense: \"a\\0b\"\n---\n":       "",
		"---\n1: x\nlicense: mit\n---\n":       "mit",
	} {
		card, err := hfCard(text)
		if err != nil {
			t.Errorf("%q: %v", text, err)
		}
		if got := hfLicense(storableHFCard(card)); got != want {
			t.Errorf("%q: license %q, want %q", text, got, want)
		}
	}
}

// Commits at the same time, on the real tables and with the lock that replicas share, make one
// history. A deleted commit takes only the files that no other one has.
func TestHuggingFaceOnDatabase(t *testing.T) {
	f := hfFixture(t)
	db, repo := onDatabase(t, f, "ml", hfModel)
	backend := f.svc.Backend.(sqlArtifacts).sql
	replica := func() *Service {
		return &Service{Backend: f.svc.Backend, Auth: f.svc.Auth, MaxBlobBytes: 1 << 20, UploadDir: f.svc.UploadDir, Lock: backend.Lock}
	}
	first := f.hfFirst()
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			svc := replica()
			r := *f
			r.router = newFixture(t).router
			svc.RegisterHuggingFace(r.router)
			r.hfCommit("acme/m", "main", 200, hfText64(fmt.Sprintf("f%d", i), fmt.Sprint(i)))
		})
	}
	wg.Wait()
	var log []struct{ ID string }
	f.hfGet("ml/api/models/acme/m/commits/main", &log)
	var tree []struct{ Path string }
	f.hfGet("ml/api/models/acme/m/tree/main?recursive=1", &tree)
	if len(log) != 7 || len(tree) != 10 {
		t.Errorf("%d commits, %d files and folders", len(log), len(tree))
	}

	artifacts := repository.NewArtifactRepository(db)
	queued := func() []string {
		t.Helper()
		rows, err := db.Query(`SELECT storage_id FROM content_deletions WHERE repository_id = $1`, repo.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			out = append(out, id)
		}
		return out
	}
	weights := blobID(sha256Digest([]byte("weights")))
	for i, c := range append(log[:6:6], struct{ ID string }{first}) {
		a, err := f.svc.Backend.FindArtifact(t.Context(), repo, "acme/m", c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := artifacts.DeleteByTenant(a.ID, f.tenantA); err != nil {
			t.Fatal(err)
		}
		if gone := slices.Contains(queued(), weights); gone != (i == 6) {
			t.Fatalf("after %d deletions, the weights are to be removed: %t", i+1, gone)
		}
	}
	if n := len(queued()); n != 7+6+3 { // lists of files, one file of each commit, and the first three
		t.Errorf("%d files are to be removed", n)
	}
}

// The real client, when it is installed: hf upload, hf download and what goes with them.
func TestHuggingFaceClient(t *testing.T) {
	hf, err := exec.LookPath("hf")
	if err != nil {
		t.Skip("hf is not installed")
	}
	f := hfFixture(t)
	f.svc.MaxBlobBytes = 16 << 20
	srv := httptest.NewServer(http.HandlerFunc(f.router.ServeHTTP))
	defer srv.Close()
	dir := t.TempDir()
	run := func(repo, key string, args ...string) (string, error) {
		cmd := exec.Command(hf, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "HF_ENDPOINT="+srv.URL+"/hf/"+repo, "HF_TOKEN="+key, "HF_HUB_DISABLE_XET=1", "HF_HOME="+filepath.Join(dir, "home"), "HF_HUB_DISABLE_TELEMETRY=1")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(repo, key string, args ...string) {
		t.Helper()
		if out, err := run(repo, key, args...); err != nil {
			t.Fatalf("hf %v: %v\n%s", args, err, out)
		}
	}
	files := map[string]string{"README.md": hfReadme, "model.bin": strings.Repeat("\x00\x01weights", 200_000), "a/b.txt": "text", "empty": ""}
	for name, text := range files {
		p := filepath.Join(dir, "m", name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for repo, kind := range map[string]string{"ml": "model", "data": "dataset"} {
		must(repo, "key-a:rw", "upload", "acme/x", "m", "--repo-type", kind)
		must(repo, "key-a:rw", "upload", "acme/x", "m/a/b.txt", "c.txt", "--repo-type", kind, "--revision", "dev")
		must(repo, "key-a:ro", "download", "acme/x", "--repo-type", kind, "--local-dir", "out-"+repo)
		must(repo, "key-a:ro", "download", "acme/x", "c.txt", "--repo-type", kind, "--revision", "dev")
		for name, text := range files {
			if got, err := os.ReadFile(filepath.Join(dir, "out-"+repo, name)); err != nil || string(got) != text {
				t.Errorf("%s of %s: %d bytes, %v", name, repo, len(got), err)
			}
		}
		if out, err := run(repo, "key-a:ro", "upload", "acme/x", "m/README.md", "z", "--repo-type", kind); err == nil {
			t.Errorf("upload with a read key: %s", out)
		}
	}
	f.mem.mu.Lock()
	for _, a := range f.mem.artifacts {
		f.blocked[a.Name+"@"+a.Version] = true
	}
	f.mem.mu.Unlock()
	if out, err := run("ml", "key-a:ro", "download", "acme/x", "README.md", "--local-dir", "late"); err == nil || !strings.Contains(out, "2 critical vulnerabilities") {
		t.Errorf("download of a blocked model: %v\n%s", err, out)
	}
}
