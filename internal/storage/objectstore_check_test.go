package storage

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func s3Check(endpoint string) ObjectStoreCheck {
	return ObjectStoreCheck{
		ObjectStoreConfig: ObjectStoreConfig{Backend: "s3", Bucket: "b", Region: "us-east-1", Endpoint: endpoint, ForcePathStyle: true},
		AccessKeyID:       "id", SecretAccessKey: "topsecret",
	}
}

func TestCheckStoreLeavesNothingBehind(t *testing.T) {
	store := NewMemoryStore()
	res := checkStore(context.Background(), store)
	if !res.OK || len(res.Steps) != 4 {
		t.Fatalf("%+v", res)
	}
	_ = store.List(context.Background(), "", func(k string, _ int64) error { t.Errorf("left %s", k); return nil })
}

// noDelete is a store whose identity may not list or delete.
type noDelete struct{ ObjectStore }

func (noDelete) Delete(context.Context, string) error { return errors.New("denied") }
func (noDelete) List(context.Context, string, func(string, int64) error) error {
	return errors.New("denied")
}

func TestCheckStoreReportsEveryMissingPermission(t *testing.T) {
	res := checkStore(context.Background(), noDelete{NewMemoryStore()})
	var failed []string
	for _, s := range res.Steps {
		if !s.OK {
			failed = append(failed, s.Name)
		}
	}
	if res.OK || strings.Join(failed, ",") != "list,delete" {
		t.Fatalf("ok %v, failed %v", res.OK, failed)
	}
	if m := res.Steps[3].Message; !strings.Contains(m, "securestor-connection-test/") {
		t.Fatalf("does not name the object left behind: %q", m)
	}
}

func TestCheckExplainsWhatTheStoreAnswers(t *testing.T) {
	for _, tc := range []struct {
		status           int
		s3code, wantCode string
	}{
		{404, "NoSuchBucket", "bucket"},
		{403, "InvalidAccessKeyId", "credentials"},
		{403, "SignatureDoesNotMatch", "credentials"},
		{403, "AccessDenied", "permission"},
		{400, "AuthorizationHeaderMalformed", "region"},
		{400, "KMS.NotFoundException", "kms"},
		{400, "<script>", "other"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, "<Error><Code>"+strings.ReplaceAll(tc.s3code, "<", "&lt;")+"</Code><Message>from the store</Message></Error>")
		}))
		res, err := s3Check(srv.URL).Run(context.Background())
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if res.OK || len(res.Steps) != 1 || res.Steps[0].Code != tc.wantCode {
			t.Errorf("%s: %+v, want %s", tc.s3code, res, tc.wantCode)
		}
		raw, _ := json.Marshal(res)
		if strings.Contains(string(raw), "from the store") || strings.Contains(string(raw), "topsecret") || strings.Contains(string(raw), "script") {
			t.Errorf("%s: passes on too much: %s", tc.s3code, raw)
		}
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	if res, err := s3Check(srv.URL).Run(context.Background()); err != nil || res.Steps[0].Code != "refused" {
		t.Errorf("closed port: %+v %v", res, err)
	}
}

func TestCheckRefusesDangerousSettings(t *testing.T) {
	azure := func(url, conn string) ObjectStoreCheck {
		return ObjectStoreCheck{ObjectStoreConfig: ObjectStoreConfig{Backend: "azure", Bucket: "c", AccountURL: url, ConnectionString: conn}}
	}
	gcs := func(key string) ObjectStoreCheck {
		return ObjectStoreCheck{ObjectStoreConfig: ObjectStoreConfig{Backend: "gcs", Bucket: "b"}, GCSCredentials: key}
	}
	half := s3Check("")
	half.SecretAccessKey = ""
	newline := s3Check("")
	newline.Prefix = "a\nJWT_SECRET=x"
	for name, c := range map[string]ObjectStoreCheck{
		"no backend":           {},
		"metadata service":     s3Check("http://169.254.169.254"),
		"metadata, IPv6":       s3Check("http://[::ffff:169.254.169.254]"),
		"metadata name":        s3Check("http://metadata.google.internal."),
		"file":                 s3Check("file:///etc/passwd"),
		"login in the address": s3Check("https://user:pw@example.com"),
		"half a key":           half,
		"line break":           newline,
		// The server's own token would go to whoever runs that host
		"azure identity elsewhere": azure("https://blob.core.windows.net.example.com", ""),
		"azure over http":          azure("http://a.blob.core.windows.net", ""),
		"azure connection string":  azure("", "DefaultEndpointsProtocol=http;AccountName=a;AccountKey=a2V5;BlobEndpoint=http://169.254.169.254/a;"),
		"external account":         gcs(`{"type":"external_account","credential_source":{"executable":{"command":"id"}}}`),
		"other token address":      gcs(`{"type":"service_account","client_email":"a@b","private_key":"k","token_uri":"http://10.0.0.1/"}`),
	} {
		if res, err := c.Run(context.Background()); err == nil {
			t.Errorf("%s: accepted: %+v", name, res)
		}
	}
	if err := azure("https://acme.blob.core.windows.net", "").Validate(); err != nil {
		t.Error(err)
	}
	if err := s3Check("http://10.1.2.3:9000").Validate(); err != nil {
		t.Errorf("private address for MinIO: %v", err)
	}
}

// A name can resolve to a refused address, so connecting is checked, too.
func TestGuardChecksTheAddressConnectedTo(t *testing.T) {
	for addr, refused := range map[string]bool{
		"169.254.169.254": true, "::ffff:169.254.170.2": true, "fe80::1%eth0": true, "fd00:ec2::254": true, "0.0.0.0": true,
		"10.0.0.5": false, "127.0.0.1": false, "52.216.0.1": false,
	} {
		if got := refusedAddr(netip.MustParseAddr(addr)); got != refused {
			t.Errorf("%s: refused = %v", addr, got)
		}
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	// 0.0.0.0 reaches this machine on Linux, so only the guard can refuse it
	url := strings.Replace(srv.URL, "127.0.0.1", "0.0.0.0", 1)
	resp, err := connectOptions{check: true, refuseInternal: true}.httpClient().Get(url)
	if err == nil {
		resp.Body.Close()
	}
	if !errors.Is(err, errRefusedAddress) {
		t.Errorf("connected to a refused address: %v", err)
	}
	if resp, err = (connectOptions{check: true, refuseInternal: true}).httpClient().Get(srv.URL); err != nil {
		t.Fatalf("private address: %v", err)
	}
	resp.Body.Close()
}

func TestCheckEnvNamesSecretsWithoutTheirValue(t *testing.T) {
	c := s3Check("http://minio:9000")
	raw, _ := json.Marshal(c.Env())
	if strings.Contains(string(raw), "topsecret") || !strings.Contains(string(raw), "AWS_SECRET_ACCESS_KEY") {
		t.Fatalf("%s", raw)
	}
	// What the page prints must give the server the same settings
	for _, e := range c.Env() {
		t.Setenv(e.Name, e.Value)
	}
	if got := ObjectStoreConfigFromEnv(); got != c.ObjectStoreConfig {
		t.Fatalf("settings read back as %+v, want %+v", got, c.ObjectStoreConfig)
	}
}

// Against real servers, like TestS3StoreMeetsTheContract.
func TestCheckAgainstS3(t *testing.T) {
	endpoint, bucket := os.Getenv("TEST_S3_ENDPOINT"), os.Getenv("TEST_S3_BUCKET")
	if endpoint == "" || bucket == "" {
		t.Skip("TEST_S3_ENDPOINT and TEST_S3_BUCKET not set")
	}
	c := s3Check(endpoint)
	c.Bucket, c.AccessKeyID, c.SecretAccessKey = bucket, os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY")
	if res, err := c.Run(context.Background()); err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	missing := c
	missing.Bucket = "securestor-no-such-bucket"
	if res, err := missing.Run(context.Background()); err != nil || res.OK || res.Steps[0].Code != "bucket" {
		t.Errorf("missing bucket: %+v %v", res, err)
	}
	wrong := c
	wrong.SecretAccessKey = "wrong"
	if res, err := wrong.Run(context.Background()); err != nil || res.OK || res.Steps[0].Code != "credentials" {
		t.Errorf("wrong secret: %+v %v", res, err)
	}
	// The health check lists, because a missing bucket is "not found" otherwise
	store, err := NewObjectStore(context.Background(), missing.ObjectStoreConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.List(context.Background(), "x", func(string, int64) error { return nil }); err == nil {
		t.Error("listing a missing bucket works")
	}
}
