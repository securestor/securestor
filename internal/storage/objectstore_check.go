package storage

// The connection test of the platform's Storage page: does an object store
// accept every operation SecureStor needs? It changes no settings and keeps
// no credentials.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/aws/smithy-go"
	"github.com/google/uuid"
	"google.golang.org/api/googleapi"
)

const (
	checkAttempts    = 2 // a person is waiting for the answer
	checkStepTimeout = 10 * time.Second
)

// ObjectStoreCheck is what to test: the settings, and credentials that are
// used for the test only. Without credentials the server's own identity is
// used, as at startup.
type ObjectStoreCheck struct {
	ObjectStoreConfig
	AccessKeyID     string // S3
	SecretAccessKey string // S3
	GCSCredentials  string // GCS: the JSON key file of a service account
	// CACert (PEM) is trusted for an S3 endpoint in addition to the system's
	// certificates.
	CACert string
}

// CheckStep is one operation of a connection test.
type CheckStep struct {
	Name    string `json:"name"` // write, read, list, delete
	OK      bool   `json:"ok"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	Detail  string `json:"detail,omitempty"` // the store's own error code
}

// CheckResult is the outcome of a connection test.
type CheckResult struct {
	OK    bool        `json:"ok"`
	Store string      `json:"store"`
	Steps []CheckStep `json:"steps"`
}

// EnvSetting is one line of the server's settings. A secret has no value.
type EnvSetting struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Secret bool   `json:"secret,omitempty"`
}

// connectOptions are for connection tests and for connections entered in the
// Storage page; the zero value is for the server's own settings.
type connectOptions struct {
	accessKeyID, secretAccessKey, gcsCredentials string
	// check: give up early. refuseInternal: do not connect to addresses only
	// the server itself should reach.
	check, refuseInternal bool
	roots                 *x509.CertPool // nil: the system's
}

var errRefusedAddress = errors.New("this address is not allowed")

// guard refuses metadata services and other link-local addresses at the
// moment of connecting, so a DNS name that points there does not help. Private
// addresses are fine: that is where MinIO and Ceph run.
func (o connectOptions) guard(d *net.Dialer) {
	if !o.refuseInternal {
		return
	}
	// Files of other stores must not wait long for one that is down
	d.Timeout = checkStepTimeout
	d.Control = func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || refusedAddr(ap.Addr()) {
			return errRefusedAddress
		}
		return nil
	}
}

func (o connectOptions) httpClient() *http.Client {
	d := &net.Dialer{Timeout: checkStepTimeout}
	o.guard(d)
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment, DialContext: d.DialContext, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: checkStepTimeout, IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 64,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Metadata services outside the link-local ranges.
var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"),   // AWS
	netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud
	netip.MustParseAddr("168.63.129.16"),   // Azure
}

func refusedAddr(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, m := range metadataAddrs {
		if a == m {
			return true
		}
	}
	return a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified()
}

// Hosts of Azure Blob Storage. The server's identity is sent as a token that
// whoever receives it can use, so it goes to these only.
var azureBlobHosts = []string{
	".blob.core.windows.net", ".blob.storage.azure.net", ".blob.core.usgovcloudapi.net", ".blob.core.chinacloudapi.cn",
}

// Validate reports the first setting that cannot work, in words for the
// person who entered it.
func (c ObjectStoreCheck) Validate() error {
	for name, v := range map[string]string{
		"bucket": c.Bucket, "prefix": c.Prefix, "region": c.Region, "endpoint": c.Endpoint, "KMS key": c.KMSKeyID,
		"account URL": c.AccountURL, "connection string": c.ConnectionString, "access key ID": c.AccessKeyID, "secret access key": c.SecretAccessKey,
	} {
		if strings.ContainsFunc(v, unicode.IsControl) {
			return fmt.Errorf("the %s contains a line break or another control character", name)
		}
	}
	if c.Bucket == "" {
		if c.Backend == "azure" {
			return errors.New("enter the container")
		}
		return errors.New("enter the bucket")
	}
	if strings.ContainsAny(c.Bucket, "/ ") {
		return errors.New("the bucket is a name without slashes or spaces; put a folder in the prefix")
	}
	if c.PartSizeMB != 0 && c.PartSizeMB < 5 {
		return errors.New("the part size must be at least 5 MB")
	}
	if c.CACert != "" && (c.Backend != "s3" || c.Endpoint == "") {
		return errors.New("a certificate can be given for an S3-compatible store with an endpoint only")
	}
	switch c.Backend {
	case "s3":
		if (c.AccessKeyID == "") != (c.SecretAccessKey == "") {
			return errors.New("enter both the access key ID and the secret access key, or neither to use the server's own identity")
		}
		if c.SSE != "" && c.SSE != "AES256" && c.SSE != "aws:kms" {
			return errors.New("the encryption must be empty, AES256 or aws:kms")
		}
		if _, err := c.roots(); err != nil {
			return err
		}
		if c.Endpoint != "" {
			_, err := checkEndpoint("endpoint", c.Endpoint)
			return err
		}
	case "gcs":
		if c.GCSCredentials != "" {
			return checkServiceAccount(c.GCSCredentials)
		}
	case "azure":
		if c.ConnectionString != "" {
			return nil // its address is checked once it is parsed
		}
		if c.AccountURL == "" {
			return errors.New("enter the account URL, such as https://<account>.blob.core.windows.net")
		}
		u, err := checkEndpoint("account URL", c.AccountURL)
		if err != nil {
			return err
		}
		if u.Scheme == "https" && u.Port() == "" {
			for _, suffix := range azureBlobHosts {
				if strings.HasSuffix(strings.ToLower(u.Hostname()), suffix) {
					return nil
				}
			}
		}
		return errors.New("the account URL must be the https address of an Azure Blob Storage account, such as https://<account>.blob.core.windows.net")
	default:
		return errors.New("the backend must be s3, gcs or azure")
	}
	return nil
}

func checkEndpoint(name, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("the %s must start with http:// or https://", name)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("the %s must be an address only, without a user name or parameters", name)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if a, err := netip.ParseAddr(host); (err == nil && refusedAddr(a)) || host == "metadata.google.internal" {
		return nil, fmt.Errorf("the %s is an address that cannot be used for storage", name)
	}
	return u, nil
}

// checkServiceAccount accepts service account keys only: other kinds of
// credential files can name programs to run and addresses to call.
func checkServiceAccount(raw string) error {
	var k struct {
		Type       string `json:"type"`
		TokenURI   string `json:"token_uri"`
		Email      string `json:"client_email"`
		PrivateKey string `json:"private_key"`
	}
	if json.Unmarshal([]byte(raw), &k) != nil || k.Type != "service_account" || k.Email == "" || k.PrivateKey == "" {
		return errors.New("the credentials must be the JSON key file of a Google service account")
	}
	if k.TokenURI != "" && k.TokenURI != "https://oauth2.googleapis.com/token" {
		return errors.New("the token_uri of the service account key must be https://oauth2.googleapis.com/token")
	}
	return nil
}

// roots are the certificates to trust, nil for the system's.
func (c ObjectStoreCheck) roots() (*x509.CertPool, error) {
	if c.CACert == "" {
		return nil, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	rest, found := []byte(c.CACert), false
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("the certificate file contains something else, such as a private key; paste only the certificate of the authority (PEM)")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("the certificate cannot be read; paste it in PEM format, with the lines BEGIN CERTIFICATE and END CERTIFICATE")
		}
		pool.AddCert(cert)
		found = true
	}
	if !found || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("the certificate cannot be read; paste it in PEM format, with the lines BEGIN CERTIFICATE and END CERTIFICATE")
	}
	return pool, nil
}

// RunStrict is Run, and also tests what large files need: an upload in
// several parts, reading from the middle, and a list of several pages. Stores
// that are only similar to S3 differ there.
func (c ObjectStoreCheck) RunStrict(ctx context.Context) (*CheckResult, error) {
	res, err := c.Run(ctx)
	if err != nil || !res.OK {
		return res, err
	}
	c.PartSizeMB = 5
	store, err := c.Open(ctx)
	if err != nil {
		return nil, err
	}
	checkLarge(ctx, store, res)
	return res, nil
}

// Run tests the settings. The error says what is wrong with the settings
// themselves; what the store answers is in the result.
func (c ObjectStoreCheck) Run(ctx context.Context) (*CheckResult, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	roots, err := c.roots()
	if err != nil {
		return nil, err
	}
	return runCheck(ctx, c.ObjectStoreConfig, connectOptions{
		accessKeyID: c.AccessKeyID, secretAccessKey: c.SecretAccessKey, gcsCredentials: c.GCSCredentials,
		check: true, refuseInternal: true, roots: roots,
	})
}

// Open connects to the store for normal use, with the same limits on addresses
// as the test.
func (c ObjectStoreCheck) Open(ctx context.Context) (ObjectStore, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	roots, err := c.roots()
	if err != nil {
		return nil, err
	}
	return newObjectStore(ctx, c.ObjectStoreConfig, connectOptions{
		accessKeyID: c.AccessKeyID, secretAccessKey: c.SecretAccessKey, gcsCredentials: c.GCSCredentials,
		refuseInternal: true, roots: roots,
	})
}

// CheckObjectStoreFromEnv tests the store the server is set up with.
func CheckObjectStoreFromEnv(ctx context.Context) (*CheckResult, error) {
	c := ObjectStoreConfigFromEnv()
	if !c.Enabled() {
		return nil, errors.New("this server keeps artifacts on its own disk, not in an object store")
	}
	return runCheck(ctx, c, connectOptions{check: true})
}

func runCheck(ctx context.Context, c ObjectStoreConfig, o connectOptions) (*CheckResult, error) {
	cctx, cancel := context.WithTimeout(ctx, checkStepTimeout)
	defer cancel()
	store, err := newObjectStore(cctx, c, o)
	if err != nil {
		return failedCheck(c, err), nil
	}
	switch s := store.(type) {
	case *gcsStore:
		defer s.client.Close()
	case *azureStore:
		if o.refuseInternal {
			if u, err := url.Parse(s.client.URL()); err != nil {
				return nil, errors.New("the connection string has no valid address")
			} else if _, err := checkEndpoint("address in the connection string", u.Scheme+"://"+u.Host); err != nil {
				return nil, err
			}
		}
	}
	return checkStore(ctx, store), nil
}

func failedCheck(c ObjectStoreConfig, err error) *CheckResult {
	logCheck("connect", err)
	step := CheckStep{Name: "write"}
	step.Code, step.Message, step.Detail = explain(err)
	return &CheckResult{Store: c.Backend + ": " + c.Bucket, Steps: []CheckStep{step}}
}

// checkStore writes, reads, lists and deletes one small object. When writing
// works, the other steps all run, so one test shows every missing permission.
func checkStore(ctx context.Context, store ObjectStore) *CheckResult {
	key := "securestor-connection-test/" + uuid.NewString()
	content := []byte("SecureStor connection test. This object can be deleted.\n")
	res := &CheckResult{Store: store.String(), OK: true}
	run := func(name string, f func(context.Context) error) bool { return res.run(ctx, name, checkStepTimeout, f) }
	if !run("write", func(ctx context.Context) error { return store.Put(ctx, key, bytes.NewReader(content)) }) {
		return res
	}
	run("read", func(ctx context.Context) error {
		if n, err := store.Size(ctx, key); err != nil {
			return err
		} else if n != int64(len(content)) {
			return errWrongContent
		}
		rc, err := store.Get(ctx, key, 0, -1)
		if err != nil {
			return err
		}
		defer rc.Close()
		got, err := io.ReadAll(io.LimitReader(rc, 1<<10))
		if err == nil && !bytes.Equal(got, content) {
			err = errWrongContent
		}
		return err
	})
	run("list", func(ctx context.Context) error {
		found := false
		if err := store.List(ctx, key, func(k string, _ int64) error { found = found || k == key; return nil }); err != nil {
			return err
		}
		if !found {
			return errNotListed
		}
		return nil
	})
	run("delete", func(ctx context.Context) error {
		if err := store.Delete(ctx, key); err != nil {
			return fmt.Errorf("%w: %w", errLeftBehind, err)
		}
		return nil
	})
	if last := &res.Steps[len(res.Steps)-1]; !last.OK {
		last.Message += " The test object " + key + " is still there; delete it yourself."
	}
	return res
}

func (res *CheckResult) run(ctx context.Context, name string, limit time.Duration, f func(context.Context) error) bool {
	// Without the caller's cancellation, so that a closed browser tab does
	// not leave the object behind
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	defer cancel()
	step := CheckStep{Name: name, OK: true}
	if err := f(sctx); err != nil {
		logCheck(name, err)
		step.OK, res.OK = false, false
		step.Code, step.Message, step.Detail = explain(err)
	}
	res.Steps = append(res.Steps, step)
	return step.OK
}

// pagedStore can list with a given page size.
type pagedStore interface {
	listPages(ctx context.Context, prefix string, pageSize int32, fn func(key string, size int64) error) error
}

// checkLarge adds the steps "large", "range" and "pages" to a check. store
// uploads in parts of 5 MB.
func checkLarge(ctx context.Context, store ObjectStore, res *CheckResult) {
	const limit = time.Minute
	dir := "securestor-connection-test/" + uuid.NewString() + "/"
	key := dir + "large"
	content := make([]byte, 5<<20+4321)
	for i := range content {
		content[i] = byte(i * 31 >> 7)
	}
	keys := []string{key}
	ok := res.run(ctx, "large", limit, func(ctx context.Context) error {
		if err := store.Put(ctx, key, bytes.NewReader(content)); err != nil {
			return err
		}
		n, err := store.Size(ctx, key)
		if err == nil && n != int64(len(content)) {
			err = errWrongContent
		}
		return err
	})
	if ok {
		res.run(ctx, "range", limit, func(ctx context.Context) error {
			const off, length = 5<<20 - 100, 1000 // across the border of the parts
			rc, err := store.Get(ctx, key, off, length)
			if err != nil {
				return err
			}
			defer rc.Close()
			got, err := io.ReadAll(io.LimitReader(rc, length+1))
			if err == nil && !bytes.Equal(got, content[off:off+length]) {
				err = errWrongContent
			}
			return err
		})
	}
	if paged, is := store.(pagedStore); ok && is {
		for _, name := range []string{"a", "b"} {
			keys = append(keys, dir+name)
		}
		res.run(ctx, "pages", limit, func(ctx context.Context) error {
			for _, k := range keys[1:] {
				if err := store.Put(ctx, k, strings.NewReader("x")); err != nil {
					return err
				}
			}
			seen := map[string]bool{}
			if err := paged.listPages(ctx, dir, 1, func(k string, _ int64) error { seen[k] = true; return nil }); err != nil {
				return err
			}
			if len(seen) != len(keys) {
				return errNotListed
			}
			return nil
		})
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	defer cancel()
	for _, k := range keys {
		if err := store.Delete(cctx, k); err != nil {
			logCheck("delete", err)
		}
	}
}

// logCheck leaves out the address of a failed request: an Azure connection
// string can put a signature in it.
func logCheck(step string, err error) {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	slog.Warn("object store connection test failed", "component", "storage", "step", step, "error", err)
}

var (
	errWrongContent = errors.New("read back something else")
	errNotListed    = errors.New("object missing from the list")
	errLeftBehind   = errors.New("not deleted")
)

// ExplainStoreError says in words for people why a store refused something. It
// contains no addresses or keys; those may be in the logged error.
func ExplainStoreError(err error) string {
	_, message, detail := explain(err)
	if detail != "" {
		message += " (" + detail + ")"
	}
	return message
}

// storeAnswer returns the HTTP status and the error code in a store's answer;
// both are empty when there was no answer.
func storeAnswer(err error) (status int, detail string) {
	var s3err smithy.APIError
	var azerr *azcore.ResponseError
	var gerr *googleapi.Error
	var httpErr interface{ HTTPStatusCode() int }
	switch {
	case errors.As(err, &azerr):
		detail, status = azerr.ErrorCode, azerr.StatusCode
	case errors.As(err, &gerr):
		status = gerr.Code
	case errors.As(err, &s3err):
		detail = s3err.ErrorCode()
		if errors.As(err, &httpErr) {
			status = httpErr.HTTPStatusCode()
		}
	}
	return status, detail
}

// StoreUnavailable reports whether err means that the store did not answer, so
// that the same request can work later without a change to the settings. A
// store that refuses the request, such as for wrong credentials, a missing
// bucket or an untrusted certificate, is not unavailable.
func StoreUnavailable(err error) bool {
	if err == nil {
		return false
	}
	switch code, _, _ := explain(err); code {
	case "dns", "refused", "timeout":
		return true
	case "tls", "address", "identity":
		return false
	}
	if status, _ := storeAnswer(err); status != 0 {
		return status >= http.StatusInternalServerError || status == http.StatusTooManyRequests
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// StoreAnswered reports whether the error is an answer of a store, for example
// that access is denied, rather than about the content of an object.
func StoreAnswered(err error) bool {
	if err == nil {
		return false
	}
	status, _ := storeAnswer(err)
	return status != 0
}

// explain turns a store's error into a code, a sentence and the store's own
// error code. Other text from the store is not passed on.
func explain(err error) (code, message, detail string) {
	status, detail := storeAnswer(err)
	detail = shortCode(detail)
	if detail == "" && status != 0 {
		detail = "HTTP " + strconv.Itoa(status)
	}

	var dns *net.DNSError
	var unknownCA x509.UnknownAuthorityError
	var badHost x509.HostnameError
	var badCert *tls.CertificateVerificationError
	var plainHTTP tls.RecordHeaderError
	var noAzureLogin *azidentity.AuthenticationFailedError
	text := err.Error()
	switch {
	case errors.Is(err, errWrongContent):
		return "content", "The store returned something other than what was written.", ""
	case errors.Is(err, errNotListed):
		return "list", "The object was written but is missing from the list.", ""
	case errors.Is(err, errRefusedAddress):
		return "address", "The address leads to a place that cannot be used for storage.", ""
	case errors.As(err, &dns):
		return "dns", "The address was not found. Check the endpoint, and that this server can resolve it.", ""
	case errors.As(err, &unknownCA), errors.As(err, &badHost), errors.As(err, &badCert):
		return "tls", "The certificate is not trusted by this server.", ""
	case errors.As(err, &plainHTTP), strings.Contains(text, "server gave HTTP response to HTTPS client"):
		return "tls", "The store does not use HTTPS at this address. Check http:// or https:// and the port.", ""
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused", "Nothing answers at this address and port. In a container, localhost is the container itself.", ""
	}
	switch detail {
	case "NoSuchBucket", "ContainerNotFound":
		return "bucket", "The bucket or container does not exist. Create it first; SecureStor does not.", detail
	case "InvalidAccessKeyId", "SignatureDoesNotMatch", "InvalidToken", "ExpiredToken", "AuthenticationFailed", "InvalidAuthenticationInfo":
		return "credentials", "The store does not accept the credentials.", detail
	case "PermanentRedirect", "AuthorizationHeaderMalformed", "IllegalLocationConstraintException":
		return "region", "The bucket is in another region.", detail
	}
	switch {
	case strings.HasPrefix(detail, "KMS."):
		return "kms", "The encryption key cannot be used. Check the key, its region and the permission to use it.", detail
	case status == http.StatusUnauthorized:
		return "credentials", "The store does not accept the credentials.", detail
	case status == http.StatusForbidden:
		return "permission", "Access is denied. The identity needs to read, write, list and delete objects in this bucket.", detail
	case status == http.StatusMovedPermanently, status == http.StatusTemporaryRedirect:
		return "region", "The bucket is in another region.", detail
	case status == http.StatusNotFound:
		return "bucket", "The bucket or container does not exist. Create it first; SecureStor does not.", detail
	case errors.As(err, &noAzureLogin), strings.Contains(text, "DefaultAzureCredential"),
		strings.Contains(text, "could not find default credentials"), strings.Contains(text, "failed to refresh cached credentials"),
		strings.Contains(text, "failed to retrieve credentials"):
		return "identity", "This server has no cloud identity of its own that works. Give it one, or enter credentials for the test.", ""
	case strings.Contains(text, "Invalid region"), strings.Contains(text, "Missing Region"), strings.Contains(text, "missing region"):
		return "region", "Enter the region.", ""
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout", "The store did not answer in time. Check the address and the firewall.", ""
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout", "The store did not answer in time. Check the address and the firewall.", ""
	}
	return "other", "The store refused the operation or did not answer as expected. The server's log has the details.", detail
}

// shortCode keeps an error code only if it looks like one.
func shortCode(s string) string {
	if len(s) > 80 || strings.ContainsFunc(s, func(r rune) bool {
		return r > unicode.MaxASCII || (!unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._-", r))
	}) {
		return ""
	}
	return s
}

// Env lists the server settings for these values. Secrets are named without
// their value.
func (c ObjectStoreCheck) Env() []EnvSetting {
	out := []EnvSetting{{Name: "BLOB_BACKEND", Value: c.Backend}, {Name: "BLOB_BUCKET", Value: c.Bucket}}
	add := func(name, value string) {
		if value != "" {
			out = append(out, EnvSetting{Name: name, Value: value})
		}
	}
	add("BLOB_PREFIX", c.Prefix)
	switch c.Backend {
	case "s3":
		add("BLOB_S3_REGION", c.Region)
		add("BLOB_S3_ENDPOINT", c.Endpoint)
		if c.ForcePathStyle {
			add("BLOB_S3_FORCE_PATH_STYLE", "true")
		}
		add("BLOB_S3_SSE", c.SSE)
		if c.SSE == "aws:kms" {
			add("BLOB_S3_KMS_KEY_ID", c.KMSKeyID)
		}
		if c.AccessKeyID != "" {
			add("AWS_ACCESS_KEY_ID", c.AccessKeyID)
			out = append(out, EnvSetting{Name: "AWS_SECRET_ACCESS_KEY", Secret: true})
		}
	case "gcs":
		if c.GCSCredentials != "" {
			add("GOOGLE_APPLICATION_CREDENTIALS", "/path/to/service-account.json")
		}
	case "azure":
		if c.ConnectionString != "" {
			out = append(out, EnvSetting{Name: "BLOB_AZURE_CONNECTION_STRING", Secret: true})
		} else {
			add("BLOB_AZURE_ACCOUNT_URL", c.AccountURL)
		}
	}
	if c.PartSizeMB != 0 {
		add("BLOB_PART_SIZE_MB", strconv.Itoa(c.PartSizeMB))
	}
	return out
}
