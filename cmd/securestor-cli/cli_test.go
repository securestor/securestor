package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// run executes the CLI against srv and returns stdout and the error.
func run(t *testing.T, srv *httptest.Server, args ...string) (string, error) {
	t.Helper()
	globals.server, globals.apiKey, globals.tenant = "", "", ""
	cmd := newRootCmd()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(append([]string{"--server", srv.URL, "--api-key", "k-123"}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func exitCode(err error) int {
	if err == nil {
		return exitOK
	}
	var ce *codedError
	if errors.As(err, &ce) {
		return ce.code
	}
	return exitError
}

func checkServer(t *testing.T, decisions ...string) (*httptest.Server, *int32) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/v1/policy/check" {
			http.NotFound(w, r)
			return
		}
		n := int(atomic.AddInt32(&calls, 1)) - 1
		if n >= len(decisions) {
			n = len(decisions) - 1
		}
		d := decisions[n]
		status := map[string]string{"pass": "pass", "warn": "warn", "fail": "fail", "pending": "pending"}[d]
		json.NewEncoder(w).Encode(map[string]interface{}{
			"decision": d, "allowed": d == "pass" || d == "warn",
			"checks":   []map[string]string{{"name": "scan", "status": status, "detail": "scan " + d}},
			"artifact": map[string]string{"id": "a1", "name": "app", "version": "1.0"},
		})
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestCheckExitCodes(t *testing.T) {
	for _, tc := range []struct {
		decision string
		code     int
	}{{"pass", exitOK}, {"warn", exitOK}, {"fail", exitFail}, {"pending", exitPending}} {
		srv, _ := checkServer(t, tc.decision)
		out, err := run(t, srv, "check", "--artifact-id", "a1")
		if got := exitCode(err); got != tc.code {
			t.Errorf("%s: exit %d, want %d (%v)", tc.decision, got, tc.code, err)
		}
		if !strings.Contains(out, "app@1.0: "+strings.ToUpper(tc.decision)) {
			t.Errorf("%s: output %q", tc.decision, out)
		}
	}
}

func TestCheckWaitsForPendingScan(t *testing.T) {
	srv, calls := checkServer(t, "pending", "pending", "pass")
	_, err := run(t, srv, "check", "--artifact-id", "a1", "--wait", "5s", "--interval", "10ms")
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if *calls != 3 {
		t.Fatalf("calls = %d, want 3", *calls)
	}
}

func TestCheckNeedsArtifact(t *testing.T) {
	srv, _ := checkServer(t, "pass")
	if _, err := run(t, srv, "check", "--name", "app"); exitCode(err) != exitError {
		t.Fatalf("want usage error, got %v", err)
	}
}

func TestCheckByNameSendsQuery(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		w.Write([]byte(`{"decision":"pass","allowed":true,"checks":[]}`))
	}))
	defer srv.Close()
	if _, err := run(t, srv, "check", "--repository", "rel", "--name", "app", "--version", "2.0", "--require", "sbom,provenance"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"repository=rel", "name=app", "version=2.0", "require=sbom%2Cprovenance"} {
		if !strings.Contains(query, want) {
			t.Errorf("query %q lacks %q", query, want)
		}
	}
}

func TestCheckHTTPErrorIsExit3(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"error":"Artifact not found"}`))
	}))
	defer srv.Close()
	_, err := run(t, srv, "check", "--artifact-id", "x")
	if exitCode(err) != exitError || !strings.Contains(err.Error(), "Artifact not found") {
		t.Fatalf("got %v", err)
	}
}

func TestUploadResolvesRepository(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "app.tar.gz")
	os.WriteFile(file, []byte("payload"), 0o600)
	var fields map[string]string
	var content string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/repositories":
			w.Write([]byte(`[{"id":"r-9","name":"releases"}]`))
		case "/api/v1/artifacts/upload":
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				t.Errorf("multipart: %v", err)
			}
			fields = map[string]string{}
			for k, v := range r.MultipartForm.Value {
				fields[k] = v[0]
			}
			f, _, _ := r.FormFile("file")
			b, _ := io.ReadAll(f)
			content = string(b)
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"id":"art-1","name":"app"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	out, err := run(t, srv, "upload", file, "--repository", "releases", "--name", "app", "--version", "1.0")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "art-1" {
		t.Fatalf("out = %q", out)
	}
	if fields["repository_id"] != "r-9" || fields["name"] != "app" || fields["version"] != "1.0" || content != "payload" {
		t.Fatalf("fields %v content %q", fields, content)
	}
}

func TestAttestSendsEachJSONLine(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "prov.intoto.jsonl")
	os.WriteFile(file, []byte("{\"payloadType\":\"a\"}\n{\"payloadType\":\"b\"}\n"), 0o600)
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/artifacts/art-1/attestations" {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"attestation_id":"x","builder_id":"gh","verification_status":"verified","verified_by":"ci@example.com"}`))
	}))
	defer srv.Close()
	out, err := run(t, srv, "attest", "--artifact-id", "art-1", file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "signature verified (ci@example.com)") {
		t.Errorf("output %q", out)
	}
	if len(bodies) != 2 || !strings.Contains(bodies[1], `"b"`) {
		t.Fatalf("bodies = %v", bodies)
	}
}

func TestSignUploadsBundleAndVerifies(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "app.bundle")
	os.WriteFile(file, []byte(`{"base64Signature":"abc"}`), 0o600)
	var paths []string
	var sent map[string]json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		if strings.HasSuffix(r.URL.Path, "/signature") {
			json.NewDecoder(r.Body).Decode(&sent)
		}
		w.WriteHeader(http.StatusAccepted)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	if _, err := run(t, srv, "sign", "--artifact-id", "art-1", "--bundle", file); err != nil {
		t.Fatal(err)
	}
	want := []string{"PUT /api/v1/embedded/artifacts/art-1/signature", "POST /api/v1/embedded/artifacts/art-1/verify"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Fatalf("paths = %v", paths)
	}
	if !strings.Contains(string(sent["bundle"]), "base64Signature") {
		t.Fatalf("bundle not sent: %v", sent)
	}
}

func TestMissingConfig(t *testing.T) {
	if _, err := newClient("", "k", ""); err == nil {
		t.Fatal("want error without server")
	}
	if _, err := newClient("https://x", "", ""); err == nil {
		t.Fatal("want error without key")
	}
	c, _ := newClient("https://x/", "k", "")
	if c.base != "https://x/api/v1" {
		t.Fatalf("base = %s", c.base)
	}
}

func TestAttestRejectedSignature(t *testing.T) {
	file := filepath.Join(t.TempDir(), "prov.json")
	os.WriteFile(file, []byte(`{"payloadType":"a"}`), 0o600)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		w.Write([]byte(`{"error":"attestation signature does not verify: invalid signature"}`))
	}))
	defer srv.Close()
	_, err := run(t, srv, "attest", "--artifact-id", "art-1", file)
	if exitCode(err) != exitError || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("got %v", err)
	}
}

func TestPQKeygenAndCoSignedAttest(t *testing.T) {
	dir := t.TempDir()
	prefix := filepath.Join(dir, "ci")
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	if _, err := run(t, srv, "pq-keygen", "--output-prefix", prefix); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(prefix + ".key"); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("private key file: %v %v", st, err)
	}
	if _, err := run(t, srv, "pq-keygen", "--output-prefix", prefix); err == nil {
		t.Error("overwrote an existing key")
	}

	// A DSSE envelope (its classical signature is not checked by the CLI)
	statement := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{"sha256":"` + strings.Repeat("ab", 32) +
		`"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{}}`
	env, _ := json.Marshal(map[string]interface{}{
		"payloadType": "application/vnd.in-toto+json",
		"payload":     base64.StdEncoding.EncodeToString([]byte(statement)),
		"signatures":  []map[string]string{{"keyid": "", "sig": "c2ln"}},
	})
	file := filepath.Join(dir, "prov.json")
	os.WriteFile(file, env, 0o600)

	var body []byte
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"attestation_id":"x","verification_status":"verified","verified_by":"trusted public key"}`))
	}))
	defer srv2.Close()
	if _, err := run(t, srv2, "attest", "--artifact-id", "art-1", "--pq-key", prefix+".key", file); err != nil {
		t.Fatal(err)
	}
	var sent struct {
		Signatures []struct{ KeyID string } `json:"signatures"`
	}
	if err := json.Unmarshal(body, &sent); err != nil || len(sent.Signatures) != 2 ||
		!strings.HasPrefix(sent.Signatures[1].KeyID, "mldsa65:") {
		t.Fatalf("sent %s", body)
	}
}

func TestUploadAttachesSignatureBundle(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "fw.bin")
	bundle := filepath.Join(dir, "fw.bundle")
	os.WriteFile(file, []byte("firmware"), 0o600)
	os.WriteFile(bundle, []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle+json;version=0.3"}`), 0o600)
	var got string
	state := "recorded"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/repositories":
			w.Write([]byte(`[{"id":"r-9","name":"firmware"}]`))
		case "/api/v1/artifacts/upload":
			r.ParseMultipartForm(1 << 20)
			f, _, err := r.FormFile("signature_bundle")
			if err != nil {
				t.Errorf("no signature_bundle part: %v", err)
			} else {
				b, _ := io.ReadAll(f)
				got = string(b)
			}
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]string{"id": "art-7", "signature": state})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	out, err := run(t, srv, "upload", file, "--repository", "firmware", "--name", "fw", "--version", "2.0", "--bundle", bundle)
	if err != nil || strings.TrimSpace(out) != "art-7" || !strings.Contains(got, "sigstore.bundle") {
		t.Fatalf("out=%q err=%v bundle=%q", out, err, got)
	}
	// The server stored the file but not the signature: the command fails so CI notices.
	state = "failed: artifact type \"docker\" does not support signatures"
	if _, err := run(t, srv, "upload", file, "--repository", "firmware", "--name", "fw", "--version", "2.0", "--bundle", bundle); err == nil ||
		!strings.Contains(err.Error(), "signature was not recorded") {
		t.Fatalf("want a signature error, got %v", err)
	}
	if _, err := run(t, srv, "upload", file, "--repository", "firmware", "--name", "fw", "--version", "2.0", "--bundle", bundle, "--signature", bundle); err == nil {
		t.Fatal("--bundle with --signature accepted")
	}
}

func TestSignFindsArtifactByName(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "fw.bundle")
	os.WriteFile(bundle, []byte(`{"mediaType":"x"}`), 0o600)
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch {
		case r.URL.Path == "/api/v1/policy/check":
			q := r.URL.Query()
			if q.Get("repository") != "firmware" || q.Get("name") != "fw" || q.Get("version") != "2.0" {
				t.Errorf("lookup query %v", q)
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"decision": "fail", "artifact": map[string]string{"id": "art-7"}})
		case r.URL.Path == "/api/v1/embedded/artifacts/art-7/signature" && r.Method == http.MethodPut:
			w.WriteHeader(http.StatusAccepted)
			w.Write([]byte(`{}`))
		case r.URL.Path == "/api/v1/embedded/artifacts/art-7/verify":
			w.WriteHeader(http.StatusAccepted)
			w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	out, err := run(t, srv, "sign", "--repository", "firmware", "--name", "fw", "--version", "2.0", "--bundle", bundle)
	if err != nil {
		t.Fatalf("sign: %v (calls %v)", err, calls)
	}
	if !strings.Contains(out, "signature recorded") || !strings.Contains(out, "verification scan started") || len(calls) != 3 {
		t.Fatalf("out=%q calls=%v", out, calls)
	}
	if _, err := run(t, srv, "sign", "--bundle", bundle); err == nil {
		t.Fatal("sign without an artifact accepted")
	}
}

// GET /repositories answers with an array; the wrapped form is accepted too.
func TestDecodeRepositoryList(t *testing.T) {
	for _, body := range []string{
		`[{"id":"r-1","name":"firmware"}]`,
		`{"repositories":[{"id":"r-1","name":"firmware"}],"stats":{}}`,
	} {
		repos, err := decodeRepositoryList(json.RawMessage(body))
		if err != nil || len(repos) != 1 || repos[0].ID != "r-1" || repos[0].Name != "firmware" {
			t.Fatalf("%s: %+v, %v", body, repos, err)
		}
	}
	if _, err := decodeRepositoryList(json.RawMessage(`"nope"`)); err == nil {
		t.Fatal("a string was accepted as a repository list")
	}
}
