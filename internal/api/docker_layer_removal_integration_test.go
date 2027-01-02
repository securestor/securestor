package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/registry"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
)

func digestOf(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

// blob stores content without waiting for its copies.
func (f *removalFixture) blob(repo uuid.UUID, storageID string) {
	f.t.Helper()
	if _, err := f.blobs.Put(f.ctx, f.tenant.String(), repo.String(), storageID, bytes.NewReader([]byte("content"))); err != nil {
		f.t.Fatal(err)
	}
}

// image records an image as a push does. Its layers must be stored already.
func (f *removalFixture) image(repo uuid.UUID, tag string, layers ...string) (id uuid.UUID) {
	f.t.Helper()
	digests := make([]string, len(layers))
	for i, l := range layers {
		digests[i] = "sha256:" + digestOf(l)
	}
	f.blob(repo, "docker-manifest-"+digestOf(tag))
	f.scan(&id, `INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, metadata)
		VALUES ($1, $2, 'app', $3, 'docker', 3, 'x', jsonb_build_object('storage_id', $4::text, 'layer_digests', to_jsonb($5::text[]))) RETURNING artifact_id`,
		f.tenant, repo, tag, "docker-manifest-"+digestOf(tag), pq.Array(digests))
	return id
}

func TestDeletedImagesTakeUnusedLayers(t *testing.T) {
	f := newRemovalFixture(t)
	repo, other := f.repo(), f.repo()
	artifacts := repository.NewArtifactRepository(f.db)
	for _, l := range []string{"base", "own"} {
		f.put(repo, "docker-blob-"+digestOf(l))
	}
	f.blob(other, "docker-blob-"+digestOf("own"))
	one, two := f.image(repo, "one", "base", "own", "own"), f.image(repo, "two", "base")
	f.image(other, "one", "own")

	if err := artifacts.DeleteByTenant(one, f.tenant); err != nil {
		t.Fatal(err)
	}
	f.run()
	in := func(name string) string { return repo.String() + "/docker-blob-" + digestOf(name) }
	if got := f.left(in("own")); got != nothingLeft || f.queued() != 0 {
		t.Errorf("own layer: %s, %d queued", got, f.queued())
	}
	if f.on(f.base, in("base")) == 0 || f.on(f.node, in("base")) == 0 || f.s3.with(in("base")) == 0 {
		t.Fatalf("a layer another image uses was removed: %s", f.left(in("base")))
	}
	if f.on(f.base, other.String()+"/docker-blob-"+digestOf("own")) == 0 {
		t.Fatal("a layer of another repository was removed")
	}
	if err := artifacts.Delete(two); err != nil {
		t.Fatal(err)
	}
	f.run()
	if got := f.left(repo.String() + "/docker-"); got != nothingLeft {
		t.Errorf("after the last image: %s", got)
	}
}

// Two images deleted at once: neither may leave the shared layer to the other.
func TestImagesDeletedTogether(t *testing.T) {
	f := newRemovalFixture(t)
	artifacts := repository.NewArtifactRepository(f.db)
	for i := 0; i < 10; i++ {
		repo := f.repo()
		f.blob(repo, "docker-blob-"+digestOf("base"))
		var wg sync.WaitGroup
		for _, id := range []uuid.UUID{f.image(repo, "one", "base"), f.image(repo, "two", "base"), f.image(repo, "three", "base")} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := artifacts.Delete(id); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		f.run()
		if n := f.on(f.base, repo.String()); n != 0 {
			t.Fatalf("round %d: %d files left", i, n)
		}
	}
}

// Images pushed before layer_digests was recorded may use any layer.
func TestLayersStayWhileAnImageDoesNotListIts(t *testing.T) {
	f := newRemovalFixture(t)
	repo := f.repo()
	layer := "docker-blob-" + digestOf("base")
	f.blob(repo, layer)
	id, old := f.image(repo, "new", "base"), f.image(repo, "old")
	f.exec(`UPDATE artifacts SET metadata = metadata - 'layer_digests' WHERE artifact_id = $1`, old)
	if err := repository.NewArtifactRepository(f.db).Delete(id); err != nil {
		t.Fatal(err)
	}
	f.run()
	if f.on(f.base, layer) == 0 || f.on(f.base, digestOf("new")) != 0 {
		t.Errorf("layer: %s, manifest: %s", f.left(layer), f.left(digestOf("new")))
	}
}

func TestPushHoldsLayers(t *testing.T) {
	f := newRemovalFixture(t)
	repo := f.repo()
	layer := "docker-blob-" + digestOf("base")
	f.blob(repo, layer)
	queue := repository.NewContentDeletionRepository(f.db)
	content := repository.StoredContent{TenantID: f.tenant, RepositoryID: repo, StorageID: layer}
	if err := repository.NewArtifactRepository(f.db).Delete(f.image(repo, "one", "base")); err != nil {
		t.Fatal(err)
	}
	claimed, err := queue.ClaimContent(f.ctx, content, contentTestLease)
	if err != nil {
		t.Fatal(err)
	}
	held, err := queue.Hold(f.ctx, f.tenant, repo, []string{layer, "docker-blob-x"}, false)
	if err != nil || len(held) != 1 || held[0] != layer {
		t.Fatalf("held %v %v", held, err)
	}
	// Claimed before the push asked: must not go on
	if _, err := queue.RemoveUnused(f.ctx, *claimed, nil); err != repository.ErrRemovalPostponed {
		t.Fatalf("removal went on: %v", err)
	}
	f.run()
	f.image(repo, "two", "base")
	f.again()
	if f.on(f.base, layer) == 0 || f.queued() != 0 {
		t.Errorf("the pushed image lost its layer: %s, %d queued", f.left(layer), f.queued())
	}
	// Asking for a layer does not delay an erasure; recording an image does
	f.exec(`INSERT INTO content_deletions (tenant_id, repository_id, storage_id, erasure_request_id) VALUES ($1, $2, $3, $4)`, f.tenant, repo, layer, uuid.New())
	if held, err := queue.Hold(f.ctx, f.tenant, repo, []string{layer}, false); err != nil || len(held) != 0 {
		t.Errorf("held content of an erasure: %v %v", held, err)
	}
	if held, err := queue.Hold(f.ctx, f.tenant, repo, []string{layer}, true); err != nil || len(held) != 1 {
		t.Errorf("did not hold: %v %v", held, err)
	}
}

const contentTestLease = 60_000_000_000

func TestErasedImageTakesLayers(t *testing.T) {
	f := newRemovalFixture(t)
	repo := f.repo()
	for _, l := range []string{"base", "own"} {
		f.put(repo, "docker-blob-"+digestOf(l))
	}
	image := f.image(repo, "one", "base", "own")
	f.image(repo, "two", "base")
	erasures := repository.NewErasureRepository(f.db)
	svc := &service.ErasureService{Repo: erasures, Audit: service.NewAuditLogService(f.db), Purge: f.remover.Purge}
	var approver uuid.UUID
	f.scan(&approver, `INSERT INTO users (tenant_id, username, email, password_hash) VALUES ($1, $2::text, $2::text || '@example.test', 'x') RETURNING user_id`, f.tenant, "ap-"+uuid.NewString()[:8])
	req, err := erasures.Create(f.ctx, repository.NewErasureRequest{TenantID: f.tenant, CreatedBy: f.user, RequestType: "gdpr_right_to_erasure",
		ScopeType: "artifact", ArtifactIDs: []uuid.UUID{image}, Reason: "asked", RequestSource: "admin", Priority: "normal"})
	if err != nil {
		t.Fatal(err)
	}
	if err := erasures.Approve(f.ctx, f.tenant, req, approver, "", nil); err != nil {
		t.Fatal(err)
	}
	done, err := svc.Execute(f.ctx, f.tenant, req, service.Actor{UserID: approver})
	if err != nil || done.CertificateID == nil {
		t.Fatalf("%+v %v", done, err)
	}
	cert, err := erasures.Certificate(f.ctx, f.tenant, *done.CertificateID)
	if err != nil {
		t.Fatal(err)
	}
	if done.ContentPurgedAt == nil || !strings.Contains(cert.CertificateData, `"stored_content": "removed"`) && !strings.Contains(cert.CertificateData, `"stored_content":"removed"`) {
		t.Errorf("purged %v, %s", done.ContentPurgedAt, cert.CertificateData)
	}
	if got := f.left(digestOf("own")); got != nothingLeft {
		t.Errorf("own layer: %s", got)
	}
	if f.on(f.base, digestOf("base")) == 0 {
		t.Error("the other image lost its layer")
	}
}

// dockerClient returns a Docker repository and a function that sends requests to it.
func (f *removalFixture) dockerClient() (repo uuid.UUID, do func(method, path, body string) int) {
	f.t.Helper()
	f.t.Setenv("REPLICATION_BUCKETS", "")
	f.blobs.SetDatabase(nil) // no copies: they are not the point here
	repo = f.repo()
	var name string
	f.scan(&name, `UPDATE repositories SET type = 'docker' WHERE repository_id = $1 RETURNING name`, repo)
	svc := &registry.Service{
		Backend: &registry.SQLBackend{DB: f.db, Repositories: service.NewRepositoryService(repository.NewRepositoryRepository(f.db)),
			Artifacts: service.NewArtifactService(repository.NewArtifactRepository(f.db), f.db), Blobs: f.blobs},
		Auth: registry.CredentialChecks{APIKey: func(_ context.Context, k string) (*registry.Principal, error) {
			if k != "k:s" {
				return nil, errors.New("bad key")
			}
			return &registry.Principal{UserID: f.user, TenantID: f.tenant, IsAdmin: true, RoleMayWrite: true}, nil
		}},
		MaxBlobBytes: 1 << 20, UploadDir: f.t.TempDir(),
	}
	gin.SetMode(gin.TestMode)
	router := gin.New()
	svc.RegisterDocker(router)
	return repo, func(method, path, body string) int {
		req := httptest.NewRequest(method, "/v2/"+name+path, strings.NewReader(body)).WithContext(database.WithTenantScope(context.Background(), f.tenant))
		req.SetBasicAuth("ci", "k:s")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w.Code
	}
}

// Images sharing their layers are pushed and deleted while removals run all
// the time: an image whose push succeeded can always be pulled.
func TestPushesDuringRemovals(t *testing.T) {
	f := newRemovalFixture(t)
	repo, do := f.dockerClient()
	layers := []string{"config", "base", "tools"}
	push := func(image string) int {
		refs := make([]string, len(layers))
		for i, l := range layers {
			d := "sha256:" + digestOf(l)
			refs[i] = fmt.Sprintf(`{"digest":"%s","size":%d}`, d, len(l))
			if do(http.MethodHead, "/"+image+"/blobs/"+d, "") == http.StatusOK {
				continue
			}
			if code := do(http.MethodPost, "/"+image+"/blobs/uploads/?digest="+d, l); code != http.StatusCreated {
				t.Errorf("upload: %d", code)
			}
		}
		return do(http.MethodPut, "/"+image+"/manifests/v1", fmt.Sprintf(
			`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":%s,"layers":[%s],"annotations":{"n":"%s"}}`,
			refs[0], strings.Join(refs[1:], ","), image))
	}

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				if _, err := f.remover.RunDue(f.ctx); err != nil {
					t.Error(err)
				}
			}
		}
	}()
	var pushed, refused atomic.Int32
	var wg sync.WaitGroup
	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			image := fmt.Sprintf("app%d", w)
			for i := 0; i < 25; i++ {
				switch code := push(image); code {
				case http.StatusCreated:
					pushed.Add(1)
				case http.StatusBadRequest: // a layer went during the push: clients push again
					refused.Add(1)
					continue
				default:
					t.Errorf("push: %d", code)
					continue
				}
				for _, l := range layers {
					if code := do(http.MethodGet, "/"+image+"/blobs/sha256:"+digestOf(l), ""); code != http.StatusOK {
						t.Errorf("%s was pushed, but its layer %s is gone (%d)", image, l, code)
					}
				}
				if code := do(http.MethodGet, "/"+image+"/manifests/v1", ""); code != http.StatusOK {
					t.Errorf("%s was pushed, but its manifest is gone (%d)", image, code)
				}
				if code := do(http.MethodDelete, "/"+image+"/manifests/v1", ""); code != http.StatusAccepted {
					t.Errorf("delete: %d", code)
				}
			}
			do(http.MethodDelete, "/"+image+"/manifests/v1", "") // of a refused push
		}()
	}
	wg.Wait()
	close(stop)
	<-stopped
	t.Logf("%d pushes, %d refused", pushed.Load(), refused.Load())
	if pushed.Load() < 50 {
		t.Errorf("only %d pushes succeeded, %d were refused", pushed.Load(), refused.Load())
	}
	f.exec(`UPDATE content_deletions SET next_attempt_at = NOW() WHERE tenant_id = $1`, f.tenant)
	f.run()
	if n := f.on(f.base, repo.String()); n != 0 || f.queued() != 0 {
		t.Errorf("%d files left, %d queued", n, f.queued())
	}
}

// A push that is refused or given up leaves layers that no image uses.
func TestUnusedLayersAreRemoved(t *testing.T) {
	f := newRemovalFixture(t)
	repo, do := f.dockerClient()
	blob := func(name string) string { return repo.String() + "/docker-blob-" + digestOf(name) }
	upload := func(name string) {
		t.Helper()
		if code := do(http.MethodPost, "/app/blobs/uploads/?digest=sha256:"+digestOf(name), name); code != http.StatusCreated {
			t.Fatalf("upload of %s: %d", name, code)
		}
	}
	for _, l := range []string{"alone", "config", "base"} {
		upload(l)
	}
	due := func(name string) (days float64) {
		f.scan(&days, `SELECT extract(epoch FROM next_attempt_at - now()) / 86400 FROM content_deletions WHERE tenant_id = $1 AND storage_id = $2`,
			f.tenant, "docker-blob-"+digestOf(name))
		return days
	}
	// An attempt that ended between storing the layer and queueing it
	f.exec(`DELETE FROM content_deletions WHERE tenant_id = $1 AND storage_id = $2`, f.tenant, "docker-blob-"+digestOf("alone"))
	upload("alone")

	// A client that finds the layer does not bring its end nearer
	if code := do(http.MethodHead, "/app/blobs/sha256:"+digestOf("alone"), ""); code != http.StatusOK || due("alone") < 6.9 {
		t.Fatalf("found: %d, due in %.2f days", code, due("alone"))
	}
	f.run()
	if f.on(f.base, blob("alone")) == 0 {
		t.Fatal("a layer was removed before the push could end")
	}
	// A push that starts when the time is over gets its layer
	f.exec(`UPDATE content_deletions SET next_attempt_at = NOW() WHERE tenant_id = $1`, f.tenant)
	if code := do(http.MethodHead, "/app/blobs/sha256:"+digestOf("alone"), ""); code != http.StatusOK || due("alone") <= 0 {
		t.Fatalf("found again: %d, due in %.2f days", code, due("alone"))
	}

	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"digest":"sha256:%s","size":6},"layers":[{"digest":"sha256:%s","size":4}]}`,
		digestOf("config"), digestOf("base"))
	if code := do(http.MethodPut, "/app/manifests/v1", manifest); code != http.StatusCreated {
		t.Fatalf("push: %d", code)
	}
	f.again()
	if got := f.left(blob("alone")); got != nothingLeft || f.queued() != 0 {
		t.Errorf("unused layer: %s, %d queued", got, f.queued())
	}
	for _, path := range []string{"/app/blobs/sha256:" + digestOf("config"), "/app/blobs/sha256:" + digestOf("base"), "/app/manifests/v1"} {
		if code := do(http.MethodGet, path, ""); code != http.StatusOK {
			t.Errorf("the image lost %s: %d", path, code)
		}
	}

	// Pushing the same content while an erasure waits for it does not delay the erasure
	layer := "docker-blob-" + digestOf("erased")
	f.exec(`INSERT INTO content_deletions (tenant_id, repository_id, storage_id, erasure_request_id) VALUES ($1, $2, $3, $4)`, f.tenant, repo, layer, uuid.New())
	upload("erased")
	if d := due("erased"); d > 0.1 {
		t.Errorf("the erasure waits %.2f days", d)
	}
}

// What package clients pushed before it was recorded is looked at once.
func TestRecordEncryptionOfPushedFiles(t *testing.T) {
	f := newRemovalFixture(t)
	t.Setenv("REPLICATION_BUCKETS", "")
	f.blobs.SetDatabase(nil)
	repo := f.repo()
	sealer := &registry.EnvelopeSealer{Encryption: encrypt.NewEncryptionService(encrypt.NewMockKMSClient())}
	put := func(name string, sealed bool, metadata string) uuid.UUID {
		t.Helper()
		var r io.Reader = strings.NewReader(strings.Repeat(name, 2000))
		if sealed {
			var err error
			if r, err = sealer.SealStream(f.ctx, f.tenant, r); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.blobs.Put(f.ctx, f.tenant.String(), repo.String(), name, r); err != nil {
			t.Fatal(err)
		}
		var id uuid.UUID
		f.scan(&id, `INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, metadata)
			VALUES ($1, $2, $3, '1', 'docker', 1, 'c', $4) RETURNING artifact_id`, f.tenant, repo, name, metadata)
		return id
	}
	sealed := put("sealed", true, `{"registry":"native","storage_id":"sealed","keep":"me"}`)
	plain := put("plain", false, `{"registry":"native","storage_id":"plain"}`)
	upload := put("upload", false, `{"storage_id":"upload"}`)
	gone := put("gone", false, `{"registry":"native","storage_id":"lost"}`)

	svc := &registry.Service{Backend: registry.WithVirtual(&registry.SQLBackend{DB: f.db, Blobs: f.blobs})}
	if n, err := svc.RecordEncryption(database.WithSystemScope(context.Background())); err != nil || n < 2 {
		t.Fatalf("%d %v", n, err)
	}
	for id, want := range map[uuid.UUID]string{sealed: "true/me", plain: "false/", upload: "/", gone: "/"} {
		var got string
		f.scan(&got, `SELECT COALESCE(metadata->>'content_encrypted', '') || '/' || COALESCE(metadata->>'keep', '') FROM artifacts WHERE artifact_id = $1`, id)
		if got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
}
