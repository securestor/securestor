package storage

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The errors come from the real S3 client.
func TestStoreUnavailable(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")

	answer := func(status int, code string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			if code != "" {
				fmt.Fprintf(w, "<Error><Code>%s</Code><Message>m</Message></Error>", code)
			}
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	closed := httptest.NewServer(nil)
	closed.Close()
	hangsUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	}))
	t.Cleanup(hangsUp.Close)
	untrusted := httptest.NewTLSServer(nil)
	t.Cleanup(untrusted.Close)

	for _, tc := range []struct {
		name, endpoint string
		want           bool
	}{
		{"unknown host", "http://s3.invalid:9000", true},
		{"nothing listens", closed.URL, true},
		{"connection closed", hangsUp.URL, true},
		{"overloaded", answer(503, "SlowDown"), true},
		{"gateway without a body", answer(502, ""), true},
		{"wrong key", answer(403, "InvalidAccessKeyId"), false},
		{"no permission", answer(403, "AccessDenied"), false},
		{"no bucket", answer(404, "NoSuchBucket"), false},
		{"untrusted certificate", untrusted.URL, false},
	} {
		store, err := NewObjectStore(context.Background(), ObjectStoreConfig{Backend: "s3", Bucket: "b", Region: "us-east-1", Endpoint: tc.endpoint, ForcePathStyle: true})
		if err != nil {
			t.Fatal(err)
		}
		rc, err := store.Get(context.Background(), "k", 0, -1)
		if err == nil {
			_, err = io.ReadAll(rc)
			rc.Close()
		}
		if err == nil || StoreUnavailable(err) != tc.want {
			t.Errorf("%s: unavailable %t, want %t: %v", tc.name, StoreUnavailable(err), tc.want, err)
		}
	}
	if StoreUnavailable(nil) {
		t.Error("no error counts as unavailable")
	}
}
