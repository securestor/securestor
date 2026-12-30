package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/registry"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
)

func TestReferrersLegacyBackfillPlainAndEncrypted(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprintf("encrypted=%t", encrypted), func(t *testing.T) {
			f := newReferrerFixture(t, encrypted)
			repo := f.dockerRepo()
			var name string
			f.scan(&name, "SELECT name FROM repositories WHERE repository_id=$1", repo)
			body := backfillManifestBytes(backfillSubject)
			id, digest := f.manifest(repo, "app", "", body)
			f.index(repo, "app", fallbackTag(backfillSubject), digest)
			if f.subject(id) != "/me" {
				t.Fatal("expected legacy record")
			}
			svc := &registry.Service{Backend: registry.WithVirtual(&registry.SQLBackend{DB: f.db, Repositories: service.NewRepositoryService(repository.NewRepositoryRepository(f.db)), Artifacts: service.NewArtifactService(repository.NewArtifactRepository(f.db), f.db), Blobs: f.blobs}), Sealer: f.sealer,
				Auth: registry.CredentialChecks{APIKey: func(_ context.Context, key string) (*registry.Principal, error) {
					if key != "k:s" {
						return nil, errors.New("bad key")
					}
					return &registry.Principal{UserID: f.user, TenantID: f.tenant, IsAdmin: true, RoleMayWrite: true}, nil
				}}}
			gin.SetMode(gin.TestMode)
			router := gin.New()
			svc.RegisterDocker(router)
			get := func() *httptest.ResponseRecorder {
				req := httptest.NewRequest("GET", "/v2/"+name+"/app/referrers/"+backfillSubject, nil)
				req.SetBasicAuth("ci", "k:s")
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				return w
			}
			if w := get(); w.Code != http.StatusNotFound {
				t.Fatalf("before activation %d %s", w.Code, w.Body.String())
			}
			ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
			defer cancel()
			svc.RunReferrerActivation(ctx)
			if f.subject(id) != backfillSubject+"/me" {
				t.Fatal("legacy subject not backfilled")
			}
			w := get()
			var result struct {
				SchemaVersion int    `json:"schemaVersion"`
				MediaType     string `json:"mediaType"`
				Manifests     []struct {
					Digest, MediaType, ArtifactType string
					Size                            int64
				} `json:"manifests"`
			}
			if w.Code != 200 || w.Header().Get("Content-Type") != "application/vnd.oci.image.index.v1+json" || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.SchemaVersion != 2 || result.MediaType != "application/vnd.oci.image.index.v1+json" || len(result.Manifests) != 1 {
				t.Fatalf("legacy response %d %s", w.Code, w.Body.String())
			}
			m := result.Manifests[0]
			if m.Digest != digest || m.Size != int64(len(body)) || m.MediaType != "application/vnd.oci.image.manifest.v1+json" || m.ArtifactType != "application/vnd.oci.image.config.v1+json" {
				t.Fatalf("legacy descriptor %+v", m)
			}
		})
	}
}
