package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/artifactdata"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/registry"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
)

// A Maven client reads files stored encrypted by the upload API, with the real
// database and storage.
func TestMavenReadsUploads(t *testing.T) {
	f := newRemovalFixture(t)
	repo := f.repo()
	var name string
	f.scan(&name, `UPDATE repositories SET type = 'maven' WHERE repository_id = $1 RETURNING name`, repo)
	artifacts := service.NewArtifactService(repository.NewArtifactRepository(f.db), f.db)
	store := &artifactdata.Store{Blobs: f.blobs, Encrypt: true, Encryption: encrypt.NewEncryptionService(encrypt.NewMockKMSClient()), KMSKeyID: "k"}
	user := f.user.String()
	for path, version := range map[string]string{
		"com/acme/core/1.0.0/core-1.0.0.jar":   "1.0.0",
		"com/acme/core/1.10.0/core-1.10.0.jar": "1.10.0",
		"com/acme/core_x/3.0/core_x-3.0.jar":   "3.0",
	} {
		st, err := store.Write(f.ctx, f.tenant, repo, uuid.NewString(), strings.NewReader("content of "+path), f.user)
		if err != nil {
			t.Fatal(err)
		}
		a := &models.Artifact{Name: path, Version: version, Type: "maven", RepositoryID: repo, TenantID: f.tenant, UploadedBy: &user}
		st.Apply(a)
		if err := artifacts.Create(a); err != nil {
			t.Fatal(err)
		}
	}
	svc := &registry.Service{
		Backend: &registry.SQLBackend{DB: f.db, Repositories: service.NewRepositoryService(repository.NewRepositoryRepository(f.db)), Artifacts: artifacts, Blobs: f.blobs},
		Auth: registry.CredentialChecks{APIKey: func(_ context.Context, k string) (*registry.Principal, error) {
			if k != "k:s" {
				return nil, errors.New("bad key")
			}
			return &registry.Principal{UserID: f.user, TenantID: f.tenant, IsAdmin: true, RoleMayWrite: true}, nil
		}},
		OpenUpload: func(ctx context.Context, a *models.Artifact) (registry.Blob, error) { return store.Open(ctx, a) },
	}
	gin.SetMode(gin.TestMode)
	router := gin.New()
	svc.RegisterMaven(router)
	get := func(path string) string {
		req := httptest.NewRequest(http.MethodGet, "/maven/"+name+"/"+path, nil)
		req.SetBasicAuth("ci", "k:s")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	if got := get("com/acme/core/1.0.0/core-1.0.0.jar"); got != "content of com/acme/core/1.0.0/core-1.0.0.jar" {
		t.Errorf("jar: %q", got)
	}
	doc := get("com/acme/core/maven-metadata.xml")
	if !strings.Contains(doc, "<release>1.10.0</release>") || strings.Contains(doc, "3.0") {
		t.Errorf("metadata:\n%s", doc)
	}
}
