package middleware

import "github.com/gin-gonic/gin"

// SafeContent keeps a browser from running anything this server sends. It
// serves uploaded and mirrored files on the web app's own address, where a
// script in one of them would act as the signed-in user who opened it. A page
// that needs more sets its own Content-Security-Policy.
func SafeContent() gin.HandlerFunc {
	return func(c *gin.Context) {
		h := c.Writer.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
		c.Next()
	}
}
