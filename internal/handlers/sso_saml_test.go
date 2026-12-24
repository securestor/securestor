package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSAMLStateCookieAllowsCrossSitePost(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cookie := func(https bool) string {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		if https {
			c.Request.Header.Set("X-Forwarded-Proto", "https")
		}
		setSSOStateCookie(c, "st", 600, true)
		return w.Header().Get("Set-Cookie")
	}
	if ck := cookie(true); !strings.Contains(ck, "SameSite=None") || !strings.Contains(ck, "Secure") || !strings.Contains(ck, "HttpOnly") {
		t.Fatalf("https SAML cookie %q", ck)
	}
	// Browsers reject SameSite=None without Secure, so plain HTTP keeps Lax
	if ck := cookie(false); !strings.Contains(ck, "SameSite=Lax") {
		t.Fatalf("http SAML cookie %q", ck)
	}
}
