package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/products"
)

// What the users of a product have to be told is saved apart from the product,
// so that a client that does not know it cannot erase it.
func TestIntegrationUserInformation(t *testing.T) {
	f := newReleaseFixture(t)
	p, err := f.products.CreateProduct(f.ctx, f.tenant, products.ProductInput{Name: "Gateway"}, "me")
	f.must(err)
	tenant := f.tenant
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		c.Set("tenant_id", tenant)
		c.Request = c.Request.WithContext(f.ctx)
	})
	handlers.NewProductHandler(f.products, nil, nil).RegisterRoutes(&engine.RouterGroup)
	call := func(method, path, body string, status int, parts ...string) {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		engine.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, body, w.Code, w.Body)
		}
		for _, part := range parts {
			if !strings.Contains(w.Body.String(), part) {
				t.Errorf("%s %s: no %s in %s", method, body, part, w.Body)
			}
		}
	}
	product := "/products/" + p.ID.String()
	info := product + "/user-information"
	call(http.MethodGet, info, "", http.StatusOK, `"risks":""`, `{"point":5,"status":"missing","missing":["risks"]}`, `{"point":9,"status":"optional","missing":[]}`)
	call(http.MethodPut, info, `{"website": "http://example.com"}`, http.StatusBadRequest, "website")
	call(http.MethodPut, info, `{"risks": " Do not use it outside. "}`, http.StatusOK, `"risks":"Do not use it outside."`, `{"point":5,"status":"complete","missing":[]}`)
	call(http.MethodPut, product, `{"name": "Gateway 2", "manufacturer": "ACME"}`, http.StatusOK)
	call(http.MethodGet, info, "", http.StatusOK, `"risks":"Do not use it outside."`, `"missing":["manufacturer_address","digital_contact"]`)
	call(http.MethodGet, "/products/"+uuid.NewString()+"/user-information", "", http.StatusNotFound)
	call(http.MethodPut, "/products/"+uuid.NewString()+"/user-information", `{}`, http.StatusNotFound)

	// The page for the users of a release
	r, err := f.products.CreateRelease(f.ctx, f.tenant, p.ID, products.ReleaseInput{Version: "2.0", ReleasedAt: "2026-06-30", SupportUntil: "2031-06-30"}, "me")
	f.must(err)
	page := product + "/releases/" + r.ID.String() + "/user-information"
	call(http.MethodGet, page, "", http.StatusOK, `"product":"Gateway 2"`, `"version":"2.0"`, `"support_until":"2031-06-30"`, `"manufacturer":"ACME"`, `"risks":"Do not use it outside."`)
	call(http.MethodGet, page+"?format=html&lang=da", "", http.StatusOK, `<html lang="da">`, "30. juni 2031", "Do not use it outside.")
	call(http.MethodGet, page+"?format=pdf", "", http.StatusBadRequest)
	call(http.MethodGet, page+"?format=html&lang=xx", "", http.StatusBadRequest)
	call(http.MethodGet, product+"/releases/"+uuid.NewString()+"/user-information", "", http.StatusNotFound)
	call(http.MethodPut, product, `{"name": "Gateway 2"}`, http.StatusOK)
	var organization string
	f.must(f.db.QueryRow(`SELECT name FROM tenants WHERE tenant_id = $1`, f.tenant).Scan(&organization))
	call(http.MethodGet, page, "", http.StatusOK, `"manufacturer":"`+organization+`"`)

	tenant = uuid.New() // somebody else's
	call(http.MethodGet, info, "", http.StatusNotFound)
	call(http.MethodPut, info, `{}`, http.StatusNotFound)
	call(http.MethodGet, page, "", http.StatusNotFound)
}
