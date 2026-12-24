// Package artifactdata streams artifact content into and out of storage,
// applying the tenant's envelope encryption on the way. Nothing here holds a
// whole artifact in memory, except artifacts encrypted by the earlier
// whole-file scheme, which are still readable.
package artifactdata

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/storage"
)

// ErrNotFound means the artifact has no stored data.
var ErrNotFound = errors.New("artifact data not found")

// MaxLegacyDecryptBytes caps artifacts encrypted with the earlier whole-file
// scheme, which can only be decrypted in memory.
const MaxLegacyDecryptBytes = 2 << 30

// Store reads and writes artifact content.
type Store struct {
	Blobs *storage.BlobStorage
	// Encrypt turns on envelope encryption for new writes. Reading encrypted
	// artifacts needs Encryption whatever this is set to.
	Encrypt    bool
	Encryption *encrypt.EncryptionService
	TMK        *encrypt.TMKService
	KMSKeyID   string
}

// Stored describes written content.
type Stored struct {
	StorageID string
	Size      int64  // plaintext bytes
	SHA256    string // hex SHA-256 of the plaintext
	Envelope  *encrypt.StreamEnvelope
}

// Checksum is the "sha256:<hex>" form stored on artifacts.
func (s *Stored) Checksum() string { return "sha256:" + s.SHA256 }

type countingHash struct {
	h hash.Hash
	n int64
}

func (c *countingHash) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return c.h.Write(p)
}

// Write streams src into storage under storageID. With encryption on, the
// tenant's key is created on first use and the content is stream-encrypted.
func (s *Store) Write(ctx context.Context, tenantID, repoID uuid.UUID, storageID string, src io.Reader, createdBy uuid.UUID) (*Stored, error) {
	sum := &countingHash{h: sha256.New()}
	plain := io.TeeReader(src, sum)
	var env *encrypt.StreamEnvelope
	body := plain
	if s.Encrypt {
		if s.Encryption == nil {
			return nil, errors.New("encryption is enabled but no encryption service is configured")
		}
		if s.TMK != nil {
			if _, err := s.TMK.GetActiveTMK(ctx, tenantID); err != nil {
				if _, err := s.TMK.CreateTMK(ctx, tenantID, createdBy, s.KMSKeyID); err != nil {
					return nil, fmt.Errorf("failed to initialize encryption for tenant: %w", err)
				}
			}
		}
		enc, e, err := s.Encryption.EncryptStreaming(tenantID.String(), plain, s.KMSKeyID)
		if err != nil {
			return nil, fmt.Errorf("failed to start encryption: %w", err)
		}
		body, env = enc, e
	}
	if _, err := s.Blobs.Put(ctx, tenantID.String(), repoID.String(), storageID, body); err != nil {
		return nil, err
	}
	if env != nil && env.PlaintextSize != sum.n {
		s.Blobs.DeleteArtifact(ctx, tenantID.String(), repoID.String(), storageID)
		return nil, errors.New("encrypted size does not match the input")
	}
	return &Stored{StorageID: storageID, Size: sum.n, SHA256: hex.EncodeToString(sum.h.Sum(nil)), Envelope: env}, nil
}

// Delete removes content written by Write.
func (s *Store) Delete(ctx context.Context, tenantID, repoID uuid.UUID, storageID string) error {
	return s.Blobs.DeleteArtifact(ctx, tenantID.String(), repoID.String(), storageID)
}

// Apply records where and how the content is stored on the artifact.
func (st *Stored) Apply(a *models.Artifact) {
	a.Size = st.Size
	a.Checksum = st.Checksum()
	if a.Metadata == nil {
		a.Metadata = map[string]interface{}{}
	}
	a.Metadata["storage_type"] = "erasure_coded"
	a.Metadata["storage_id"] = st.StorageID
	if st.Envelope == nil {
		return
	}
	e := st.Envelope
	a.Encrypted = true
	a.EncryptedDEK = e.EncryptedDEK
	a.EncryptionAlgorithm = e.Algorithm
	a.EncryptionVersion = e.KeyVersion
	a.EncryptionMetadata = map[string]interface{}{
		"nonce":          base64.StdEncoding.EncodeToString(e.NoncePrefix),
		"segment_size":   e.SegmentSize,
		"plaintext_size": e.PlaintextSize,
		"encrypted_at":   e.EncryptedAt,
		"tenant_id":      e.TenantID,
		"key_version":    e.KeyVersion,
		"algorithm":      e.Algorithm,
	}
	a.Metadata["encrypted_at"] = e.EncryptedAt
	a.Metadata["encryption_tenant_id"] = e.TenantID
}

// Reader is open artifact content: seekable, random access, sized.
type Reader interface {
	io.ReadSeeker
	io.ReaderAt
	io.Closer
	Size() int64
}

// StorageID returns where an artifact's content is stored.
func StorageID(a *models.Artifact) string {
	if id, ok := a.Metadata["storage_id"].(string); ok && id != "" {
		return id
	}
	return fmt.Sprintf("%s-%s-%d", a.Name, a.Version, a.CreatedAt.Unix()) // very old artifacts
}

// Open returns the plaintext of an artifact.
func (s *Store) Open(ctx context.Context, a *models.Artifact) (Reader, error) {
	obj, err := s.Blobs.Open(ctx, a.TenantID.String(), a.RepositoryID.String(), StorageID(a))
	if err != nil {
		if errors.Is(err, storage.ErrBlobNotFound) {
			return nil, fmt.Errorf("%w: %v", ErrNotFound, err)
		}
		return nil, err
	}
	if !a.Encrypted {
		return obj, nil
	}
	r, err := s.decrypt(a, obj)
	if err != nil {
		obj.Close()
		return nil, err
	}
	return r, nil
}

func (s *Store) decrypt(a *models.Artifact, obj *storage.Object) (Reader, error) {
	if s.Encryption == nil {
		return nil, errors.New("artifact is encrypted but no encryption service is configured")
	}
	if len(a.EncryptedDEK) == 0 || a.EncryptionMetadata == nil {
		return nil, errors.New("artifact encryption metadata is missing or corrupted")
	}
	nonce, err := decodeNonce(a.EncryptionMetadata["nonce"])
	if err != nil {
		return nil, err
	}

	if a.EncryptionAlgorithm == encrypt.StreamAlgorithm {
		env := &encrypt.StreamEnvelope{
			EncryptedDEK:  a.EncryptedDEK,
			NoncePrefix:   nonce,
			SegmentSize:   intValue(a.EncryptionMetadata["segment_size"]),
			PlaintextSize: int64(intValue(a.EncryptionMetadata["plaintext_size"])),
			Algorithm:     a.EncryptionAlgorithm,
			KeyVersion:    a.EncryptionVersion,
			TenantID:      a.TenantID.String(),
		}
		d, err := s.Encryption.DecryptStreaming(env, s.KMSKeyID, obj, obj.Size())
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt artifact: %w", err)
		}
		return &plainReader{SectionReader: io.NewSectionReader(d, 0, d.Size()), ra: d, closer: obj}, nil
	}

	// Earlier whole-file AES-256-GCM: decrypt in memory
	if obj.Size() > MaxLegacyDecryptBytes {
		return nil, fmt.Errorf("artifact uses the legacy encryption format and is too large to decrypt (%d bytes); re-upload it", obj.Size())
	}
	ct, err := io.ReadAll(obj)
	obj.Close()
	if err != nil {
		return nil, err
	}
	plain, err := s.Encryption.DecryptArtifact(&encrypt.EncryptedData{
		Ciphertext: ct, EncryptedDEK: a.EncryptedDEK, Nonce: nonce,
		Algorithm: a.EncryptionAlgorithm, KeyVersion: a.EncryptionVersion, TenantID: a.TenantID.String(),
	}, s.KMSKeyID)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt artifact: %w", err)
	}
	br := bytes.NewReader(plain)
	return &plainReader{SectionReader: io.NewSectionReader(br, 0, int64(len(plain))), ra: br}, nil
}

type plainReader struct {
	*io.SectionReader
	ra     io.ReaderAt
	closer io.Closer
}

func (p *plainReader) Close() error {
	if p.closer != nil {
		return p.closer.Close()
	}
	return nil
}

// decodeNonce accepts the forms the nonce has been stored in (base64 string,
// raw bytes, or a JSON array of numbers).
func decodeNonce(v interface{}) ([]byte, error) {
	switch n := v.(type) {
	case string:
		b, err := base64.StdEncoding.DecodeString(n)
		if err != nil {
			return nil, errors.New("invalid nonce encoding")
		}
		return b, nil
	case []byte:
		return n, nil
	case []interface{}:
		b := make([]byte, len(n))
		for i, x := range n {
			f, ok := x.(float64)
			if !ok || f < 0 || f > 255 {
				return nil, errors.New("invalid nonce format")
			}
			b[i] = byte(f)
		}
		return b, nil
	case nil:
		return nil, errors.New("encryption nonce not found")
	default:
		return nil, fmt.Errorf("invalid nonce data type %T", v)
	}
}

func intValue(v interface{}) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case jsonNumber:
		i, _ := n.Int64()
		return int(i)
	}
	return 0
}

type jsonNumber interface{ Int64() (int64, error) }
