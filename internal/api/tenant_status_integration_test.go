package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/promotion"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
)

// The registries as the server builds them refuse the API key of a suspended tenant.
func TestRegistriesObeyTenantStatus(t *testing.T) {
	f := newRemovalFixture(t)
	repo := f.repo()
	var name string
	f.scan(&name, `UPDATE repositories SET type = 'npm' WHERE repository_id = $1 RETURNING name`, repo)
	keys, tenants := service.NewAPIKeyManagementService(f.db), service.NewTenantManagementService(f.db)
	key, err := keys.CreateAPIKey(f.ctx, f.user, f.tenant, "ci", "", []string{"artifacts:write"}, nil, 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	svc := newRegistryService(&config.Config{StoragePath: t.TempDir()}, f.db,
		&platformStage{blobStorage: f.blobs, repositoryService: service.NewRepositoryService(repository.NewRepositoryRepository(f.db))}, &scanningStage{},
		&identityStage{apiKeyService: keys, tenantManagementService: tenants},
		&governanceStage{promotionEngine: &promotion.Engine{}}, nil, nil)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	svc.RegisterNPM(router)
	whoami := func() int {
		req := httptest.NewRequest(http.MethodGet, "/npm/"+name+"/-/whoami", nil)
		req.Header.Set("Authorization", "Bearer "+key.KeySecret)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w.Code
	}
	if code := whoami(); code != http.StatusOK {
		t.Fatalf("active tenant: %d", code)
	}
	if _, err := tenants.ChangeTenantStatus(f.ctx, f.tenant, service.TenantStatusSuspended, "unpaid invoices", 0, service.LifecycleActor{UserID: &f.user}); err != nil {
		t.Fatal(err)
	}
	if code := whoami(); code != http.StatusForbidden {
		t.Errorf("suspended tenant: %d, want 403", code)
	}
}
