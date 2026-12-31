package storage

// Object storage as the primary blob store: Amazon S3 (and S3-compatible
// services such as MinIO, Ceph RGW or Cloudflare R2), Google Cloud Storage and
// Azure Blob Storage.
//
// With an object store, blobs are not erasure coded here: the service already
// stores every object redundantly across devices and zones (S3 and GCS are
// designed for eleven nines of durability; Azure ZRS/GZRS spreads over zones),
// and every replica of the API reads and writes the same bucket, which is what
// lets it run with several replicas behind a load balancer.
//
// Credentials come from the platform's standard chain, never from settings in
// this product: IAM roles for service accounts or instance profiles on AWS,
// Workload Identity or Application Default Credentials on Google Cloud, and
// Workload Identity, managed identity or environment credentials on Azure
// (an Azure connection string is accepted for development).

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	gcs "cloud.google.com/go/storage"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
)

// ErrObjectNotFound is returned by an ObjectStore for a key that does not exist.
var ErrObjectNotFound = errors.New("object not found")

// ObjectStore is a flat key-value blob service. Keys use "/" separators.
// Implementations must give read-after-write consistency for single keys,
// which S3, GCS and Azure Blob Storage all do.
type ObjectStore interface {
	// Put streams r to key, replacing any object there. Memory use is bounded
	// by the part size, not the object size.
	Put(ctx context.Context, key string, r io.Reader) error
	// Get reads length bytes from off (length < 0: to the end).
	Get(ctx context.Context, key string, off, length int64) (io.ReadCloser, error)
	// Size returns the object's length.
	Size(ctx context.Context, key string) (int64, error)
	// Delete removes key; a missing key is not an error.
	Delete(ctx context.Context, key string) error
	// List calls fn for every key under prefix, in lexical order.
	List(ctx context.Context, prefix string, fn func(key string, size int64) error) error
	// String names the store for logs, without credentials ("s3://bucket/prefix").
	String() string
}

// ObjectStoreConfig selects and configures an object store. Backend is
// "s3", "gcs" or "azure"; empty means local disk.
type ObjectStoreConfig struct {
	Backend string
	Bucket  string // S3/GCS bucket or Azure container
	Prefix  string // optional key prefix inside the bucket

	// S3
	Region         string
	Endpoint       string // S3-compatible endpoint (MinIO, R2, Ceph); empty for AWS
	ForcePathStyle bool
	SSE            string // "", "AES256" or "aws:kms"
	KMSKeyID       string // with SSE "aws:kms"
	PartSizeMB     int    // multipart part size (default 16, minimum 5)

	// Azure
	AccountURL       string // https://<account>.blob.core.windows.net
	ConnectionString string // development only
}

// ObjectStoreConfigFromEnv reads BLOB_BACKEND, BLOB_BUCKET, BLOB_PREFIX,
// BLOB_S3_REGION, BLOB_S3_ENDPOINT, BLOB_S3_FORCE_PATH_STYLE, BLOB_S3_SSE,
// BLOB_S3_KMS_KEY_ID, BLOB_PART_SIZE_MB, BLOB_AZURE_ACCOUNT_URL and
// BLOB_AZURE_CONNECTION_STRING.
func ObjectStoreConfigFromEnv() ObjectStoreConfig {
	partMB, _ := strconv.Atoi(os.Getenv("BLOB_PART_SIZE_MB"))
	pathStyle, _ := strconv.ParseBool(os.Getenv("BLOB_S3_FORCE_PATH_STYLE"))
	return ObjectStoreConfig{
		Backend:          strings.ToLower(strings.TrimSpace(os.Getenv("BLOB_BACKEND"))),
		Bucket:           os.Getenv("BLOB_BUCKET"),
		Prefix:           os.Getenv("BLOB_PREFIX"),
		Region:           os.Getenv("BLOB_S3_REGION"),
		Endpoint:         os.Getenv("BLOB_S3_ENDPOINT"),
		ForcePathStyle:   pathStyle,
		SSE:              os.Getenv("BLOB_S3_SSE"),
		KMSKeyID:         os.Getenv("BLOB_S3_KMS_KEY_ID"),
		PartSizeMB:       partMB,
		AccountURL:       os.Getenv("BLOB_AZURE_ACCOUNT_URL"),
		ConnectionString: os.Getenv("BLOB_AZURE_CONNECTION_STRING"),
	}
}

// Enabled reports whether an object store is configured.
func (c ObjectStoreConfig) Enabled() bool {
	return c.Backend != "" && c.Backend != "local"
}

// NewObjectStore connects to the configured object store.
func NewObjectStore(ctx context.Context, c ObjectStoreConfig) (ObjectStore, error) {
	return newObjectStore(ctx, c, connectOptions{})
}

func newObjectStore(ctx context.Context, c ObjectStoreConfig, o connectOptions) (ObjectStore, error) {
	if c.Bucket == "" {
		return nil, fmt.Errorf("BLOB_BUCKET is required with BLOB_BACKEND=%s", c.Backend)
	}
	prefix := strings.Trim(c.Prefix, "/")
	if prefix != "" {
		prefix += "/"
	}
	partSize := int64(c.PartSizeMB) << 20
	if partSize == 0 {
		partSize = 16 << 20
	}
	if partSize < 5<<20 {
		return nil, fmt.Errorf("BLOB_PART_SIZE_MB must be at least 5")
	}
	switch c.Backend {
	case "s3":
		return newS3Store(ctx, c, prefix, partSize, o)
	case "gcs":
		var opts []option.ClientOption
		if o.gcsCredentials != "" {
			opts = append(opts, option.WithAuthCredentialsJSON(option.ServiceAccount, []byte(o.gcsCredentials)))
		}
		client, err := gcs.NewClient(ctx, opts...)
		if err != nil {
			return nil, fmt.Errorf("google cloud storage: %w", err)
		}
		if o.check {
			client.SetRetry(gcs.WithMaxAttempts(checkAttempts))
		}
		return &gcsStore{client: client, bucket: c.Bucket, prefix: prefix, chunk: int(partSize)}, nil
	case "azure":
		return newAzureStore(c, prefix, partSize, o)
	default:
		return nil, fmt.Errorf("unknown BLOB_BACKEND %q (want local, s3, gcs or azure)", c.Backend)
	}
}

// --- Amazon S3 and S3-compatible -------------------------------------------

type s3Store struct {
	client   *s3.Client
	bucket   string
	prefix   string
	partSize int64
	sse      s3types.ServerSideEncryption
	kmsKey   *string
}

// s3Compatible keeps the client usable with stores other than Amazon's: many of
// them refuse the checksums that the SDK otherwise adds to every upload. The
// request signature already covers the content.
func s3Compatible(o *s3.Options) {
	o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
	o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
}

func newS3Store(ctx context.Context, c ObjectStoreConfig, prefix string, partSize int64, co connectOptions) (*s3Store, error) {
	var opts []func(*awsconfig.LoadOptions) error
	if c.Region != "" {
		opts = append(opts, awsconfig.WithRegion(c.Region))
	}
	if co.accessKeyID != "" {
		opts = append(opts, awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(co.accessKeyID, co.secretAccessKey, "")))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("aws configuration: %w", err)
	}
	client := s3.NewFromConfig(cfg, s3Compatible, func(o *s3.Options) {
		if c.Endpoint != "" {
			o.BaseEndpoint = aws.String(c.Endpoint)
		}
		o.UsePathStyle = c.ForcePathStyle
		if co.refuseInternal {
			// Only for requests to the store: the credentials chain has to
			// reach the metadata service, which the guard refuses.
			c := awshttp.NewBuildableClient().WithDialerOptions(co.guard)
			if co.roots != nil {
				c = c.WithTransportOptions(func(t *http.Transport) {
					if t.TLSClientConfig == nil {
						t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
					}
					t.TLSClientConfig.RootCAs = co.roots
				})
			}
			o.HTTPClient = c
		}
		if co.check {
			o.RetryMaxAttempts = checkAttempts
		}
	})
	st := &s3Store{client: client, bucket: c.Bucket, prefix: prefix, partSize: partSize}
	switch c.SSE {
	case "":
	case "AES256":
		st.sse = s3types.ServerSideEncryptionAes256
	case "aws:kms":
		st.sse = s3types.ServerSideEncryptionAwsKms
		if c.KMSKeyID != "" {
			st.kmsKey = aws.String(c.KMSKeyID)
		}
	default:
		return nil, fmt.Errorf("BLOB_S3_SSE must be AES256 or aws:kms, got %q", c.SSE)
	}
	return st, nil
}

func (s *s3Store) String() string { return "s3://" + s.bucket + "/" + s.prefix }

func s3NotFound(err error) bool {
	var nsk *s3types.NoSuchKey
	var nf *s3types.NotFound
	if errors.As(err, &nsk) || errors.As(err, &nf) {
		return true
	}
	var api smithy.APIError
	return errors.As(err, &api) && (api.ErrorCode() == "NoSuchKey" || api.ErrorCode() == "NotFound")
}

// Put sends objects up to one part in a single request and larger ones as a
// multipart upload, reading one part at a time.
func (s *s3Store) Put(ctx context.Context, key string, r io.Reader) error {
	k := aws.String(s.prefix + key)
	first := make([]byte, s.partSize)
	n, err := io.ReadFull(r, first)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return err
	}
	if int64(n) < s.partSize {
		_, err := s.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String(s.bucket), Key: k, Body: bytesReader(first[:n]),
			ContentLength: aws.Int64(int64(n)), ServerSideEncryption: s.sse, SSEKMSKeyId: s.kmsKey,
		})
		return err
	}
	up, err := s.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(s.bucket), Key: k, ServerSideEncryption: s.sse, SSEKMSKeyId: s.kmsKey,
	})
	if err != nil {
		return err
	}
	abort := func(cause error) error {
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultAbortTimeout)
		defer cancel()
		_, _ = s.client.AbortMultipartUpload(actx, &s3.AbortMultipartUploadInput{Bucket: aws.String(s.bucket), Key: k, UploadId: up.UploadId})
		return cause
	}
	var parts []s3types.CompletedPart
	buf, size := first, n
	for num := int32(1); ; num++ {
		if num > 10000 {
			return abort(fmt.Errorf("object larger than 10000 parts of %d MiB; raise BLOB_PART_SIZE_MB", s.partSize>>20))
		}
		out, err := s.client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: aws.String(s.bucket), Key: k, UploadId: up.UploadId, PartNumber: aws.Int32(num),
			Body: bytesReader(buf[:size]), ContentLength: aws.Int64(int64(size)),
		})
		if err != nil {
			return abort(err)
		}
		parts = append(parts, s3types.CompletedPart{ETag: out.ETag, PartNumber: aws.Int32(num)})
		size, err = io.ReadFull(r, buf)
		if err == io.EOF {
			break
		}
		if err != nil && err != io.ErrUnexpectedEOF {
			return abort(err)
		}
	}
	_, err = s.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(s.bucket), Key: k, UploadId: up.UploadId,
		MultipartUpload: &s3types.CompletedMultipartUpload{Parts: parts},
	})
	if err != nil {
		return abort(err)
	}
	return nil
}

func (s *s3Store) Get(ctx context.Context, key string, off, length int64) (io.ReadCloser, error) {
	in := &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key)}
	if off > 0 || length >= 0 {
		in.Range = aws.String(httpRange(off, length))
	}
	out, err := s.client.GetObject(ctx, in)
	if err != nil {
		if s3NotFound(err) {
			return nil, ErrObjectNotFound
		}
		return nil, err
	}
	return out.Body, nil
}

func (s *s3Store) Size(ctx context.Context, key string) (int64, error) {
	out, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key)})
	if err != nil {
		if s3NotFound(err) {
			return 0, ErrObjectNotFound
		}
		return 0, err
	}
	return aws.ToInt64(out.ContentLength), nil
}

func (s *s3Store) Delete(ctx context.Context, key string) error {
	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key)})
	if err != nil && !s3NotFound(err) {
		return err
	}
	return nil
}

func (s *s3Store) List(ctx context.Context, prefix string, fn func(string, int64) error) error {
	return s.listPages(ctx, prefix, 1000, fn)
}

func (s *s3Store) listPages(ctx context.Context, prefix string, pageSize int32, fn func(string, int64) error) error {
	p := s3.NewListObjectsV2Paginator(s.client, &s3.ListObjectsV2Input{Bucket: aws.String(s.bucket), Prefix: aws.String(s.prefix + prefix), MaxKeys: aws.Int32(pageSize)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, o := range page.Contents {
			if err := fn(strings.TrimPrefix(aws.ToString(o.Key), s.prefix), aws.ToInt64(o.Size)); err != nil {
				return err
			}
		}
	}
	return nil
}

// --- Google Cloud Storage ----------------------------------------------------

type gcsStore struct {
	client *gcs.Client
	bucket string
	prefix string
	chunk  int
}

func (g *gcsStore) String() string { return "gs://" + g.bucket + "/" + g.prefix }

func (g *gcsStore) obj(key string) *gcs.ObjectHandle {
	return g.client.Bucket(g.bucket).Object(g.prefix + key)
}

// Put uses a resumable upload sent in chunks; the object appears only when
// the writer closes without error.
func (g *gcsStore) Put(ctx context.Context, key string, r io.Reader) error {
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	w := g.obj(key).NewWriter(wctx)
	w.ChunkSize = g.chunk
	if _, err := io.Copy(w, r); err != nil {
		cancel() // abandons the upload
		_ = w.Close()
		return err
	}
	return w.Close()
}

func (g *gcsStore) Get(ctx context.Context, key string, off, length int64) (io.ReadCloser, error) {
	rd, err := g.obj(key).NewRangeReader(ctx, off, length)
	if errors.Is(err, gcs.ErrObjectNotExist) {
		return nil, ErrObjectNotFound
	}
	return rd, err
}

func (g *gcsStore) Size(ctx context.Context, key string) (int64, error) {
	a, err := g.obj(key).Attrs(ctx)
	if errors.Is(err, gcs.ErrObjectNotExist) {
		return 0, ErrObjectNotFound
	}
	if err != nil {
		return 0, err
	}
	return a.Size, nil
}

func (g *gcsStore) Delete(ctx context.Context, key string) error {
	if err := g.obj(key).Delete(ctx); err != nil && !errors.Is(err, gcs.ErrObjectNotExist) {
		return err
	}
	return nil
}

func (g *gcsStore) List(ctx context.Context, prefix string, fn func(string, int64) error) error {
	it := g.client.Bucket(g.bucket).Objects(ctx, &gcs.Query{Prefix: g.prefix + prefix})
	for {
		a, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := fn(strings.TrimPrefix(a.Name, g.prefix), a.Size); err != nil {
			return err
		}
	}
}

// --- Azure Blob Storage ------------------------------------------------------

type azureStore struct {
	client    *azblob.Client
	container string
	prefix    string
	block     int64
	where     string
}

func newAzureStore(c ObjectStoreConfig, prefix string, block int64, o connectOptions) (*azureStore, error) {
	var opts *azblob.ClientOptions
	if o.check || o.refuseInternal {
		opts = &azblob.ClientOptions{ClientOptions: azcore.ClientOptions{Transport: o.httpClient()}}
		if o.check {
			opts.Retry = policy.RetryOptions{MaxRetries: checkAttempts - 1}
		}
	}
	var client *azblob.Client
	var err error
	where := c.AccountURL
	switch {
	case c.ConnectionString != "":
		client, err = azblob.NewClientFromConnectionString(c.ConnectionString, opts)
		where = "connection-string"
	case c.AccountURL != "":
		cred, cerr := azidentity.NewDefaultAzureCredential(nil)
		if cerr != nil {
			return nil, fmt.Errorf("azure credentials: %w", cerr)
		}
		client, err = azblob.NewClient(c.AccountURL, cred, opts)
	default:
		return nil, fmt.Errorf("BLOB_AZURE_ACCOUNT_URL is required with BLOB_BACKEND=azure")
	}
	if err != nil {
		return nil, fmt.Errorf("azure blob storage: %w", err)
	}
	return &azureStore{client: client, container: c.Bucket, prefix: prefix, block: block, where: where}, nil
}

func (a *azureStore) String() string {
	return "azure://" + a.where + "/" + a.container + "/" + a.prefix
}

// Put stages blocks and commits the block list at the end, so a failed upload
// never replaces the existing blob.
func (a *azureStore) Put(ctx context.Context, key string, r io.Reader) error {
	_, err := a.client.UploadStream(ctx, a.container, a.prefix+key, r, &azblob.UploadStreamOptions{
		BlockSize: a.block, Concurrency: 2,
	})
	return err
}

func (a *azureStore) Get(ctx context.Context, key string, off, length int64) (io.ReadCloser, error) {
	opts := &azblob.DownloadStreamOptions{}
	if off > 0 || length >= 0 {
		opts.Range = azblob.HTTPRange{Offset: off}
		if length >= 0 {
			opts.Range.Count = length
		}
	}
	resp, err := a.client.DownloadStream(ctx, a.container, a.prefix+key, opts)
	if err != nil {
		if bloberror.HasCode(err, bloberror.BlobNotFound) {
			return nil, ErrObjectNotFound
		}
		return nil, err
	}
	return resp.Body, nil
}

func (a *azureStore) Size(ctx context.Context, key string) (int64, error) {
	props, err := a.client.ServiceClient().NewContainerClient(a.container).NewBlobClient(a.prefix+key).GetProperties(ctx, &blob.GetPropertiesOptions{})
	if err != nil {
		if bloberror.HasCode(err, bloberror.BlobNotFound) {
			return 0, ErrObjectNotFound
		}
		return 0, err
	}
	if props.ContentLength == nil {
		return 0, nil
	}
	return *props.ContentLength, nil
}

func (a *azureStore) Delete(ctx context.Context, key string) error {
	_, err := a.client.DeleteBlob(ctx, a.container, a.prefix+key, nil)
	if err != nil && !bloberror.HasCode(err, bloberror.BlobNotFound) {
		return err
	}
	return nil
}

func (a *azureStore) List(ctx context.Context, prefix string, fn func(string, int64) error) error {
	p := a.client.NewListBlobsFlatPager(a.container, &azblob.ListBlobsFlatOptions{Prefix: to.Ptr(a.prefix + prefix)})
	for p.More() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, b := range page.Segment.BlobItems {
			var size int64
			if b.Properties != nil && b.Properties.ContentLength != nil {
				size = *b.Properties.ContentLength
			}
			if err := fn(strings.TrimPrefix(*b.Name, a.prefix), size); err != nil {
				return err
			}
		}
	}
	return nil
}

// --- helpers -----------------------------------------------------------------

const defaultAbortTimeout = time.Minute

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }

func httpRange(off, length int64) string {
	if length < 0 {
		return fmt.Sprintf("bytes=%d-", off)
	}
	return fmt.Sprintf("bytes=%d-%d", off, off+length-1)
}
