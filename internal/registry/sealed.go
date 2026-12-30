package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/models"
)

// Sealer encrypts registry blobs at rest, bound to their tenant.
type Sealer interface {
	// SealStream returns the sealed form (header + ciphertext) of r.
	SealStream(ctx context.Context, tenantID uuid.UUID, r io.Reader) (io.Reader, error)
	// OpenStream gives random access to the plaintext of a sealed blob.
	OpenStream(ctx context.Context, tenantID uuid.UUID, h sealHeader, ciphertext io.ReaderAt, size int64) (io.ReaderAt, int64, error)
	// Open decrypts a blob sealed by the earlier whole-blob format (SSREG1).
	Open(ctx context.Context, tenantID uuid.UUID, sealed []byte) ([]byte, error)
}

// Sealed blob layout: a fixed 1 KiB header (magic + JSON envelope, space
// padded) followed by the ciphertext.
//
//	SSREG2: segmented AES-256-GCM (encrypt.StreamAlgorithm); streamed, any
//	        range decryptable. Written by this version.
//	SSREG1: one AES-256-GCM message over the whole blob; still readable,
//	        but only in memory.
const (
	sealMagic      = "SSREG1\n"
	sealMagicV2    = "SSREG2\n"
	sealHeaderSize = 1024
	gcmTagSize     = 16
	// maxLegacySealed caps SSREG1 blobs, which must be decrypted in memory.
	maxLegacySealed = 2 << 30
)

type sealHeader struct {
	EncryptedDEK []byte `json:"dek"`
	Nonce        []byte `json:"nonce"`
	Algorithm    string `json:"alg"`
	KeyVersion   int    `json:"ver"`
	Size         int64  `json:"size,omitempty"` // SSREG1 only
	Segment      int    `json:"seg,omitempty"`  // SSREG2 only
}

func isSealed(b []byte) bool {
	return len(b) >= sealHeaderSize+gcmTagSize && (bytes.HasPrefix(b, []byte(sealMagic)) || bytes.HasPrefix(b, []byte(sealMagicV2)))
}

// EnvelopeSealer seals with the tenant's envelope keys (the same scheme as hosted uploads).
type EnvelopeSealer struct {
	Encryption *encrypt.EncryptionService
	TMK        *encrypt.TMKService
	KMSKeyID   string
}

// SealStream implements Sealer.
func (e *EnvelopeSealer) SealStream(ctx context.Context, tenantID uuid.UUID, r io.Reader) (io.Reader, error) {
	if e.TMK != nil {
		if _, err := e.TMK.GetActiveTMK(ctx, tenantID); err != nil {
			if _, err := e.TMK.CreateTMK(ctx, tenantID, uuid.Nil, e.KMSKeyID); err != nil {
				return nil, fmt.Errorf("initialize tenant encryption key: %w", err)
			}
		}
	}
	enc, env, err := e.Encryption.EncryptStreaming(tenantID.String(), r, e.KMSKeyID)
	if err != nil {
		return nil, err
	}
	hdr, err := packHeader(sealMagicV2, sealHeader{EncryptedDEK: env.EncryptedDEK, Nonce: env.NoncePrefix, Algorithm: env.Algorithm, KeyVersion: env.KeyVersion, Segment: env.SegmentSize})
	if err != nil {
		return nil, err
	}
	return io.MultiReader(bytes.NewReader(hdr), enc), nil
}

// OpenStream implements Sealer.
func (e *EnvelopeSealer) OpenStream(ctx context.Context, tenantID uuid.UUID, h sealHeader, ct io.ReaderAt, size int64) (io.ReaderAt, int64, error) {
	plain, err := encrypt.StreamPlaintextSize(size, h.Segment)
	if err != nil {
		return nil, 0, err
	}
	d, err := e.Encryption.DecryptStreaming(&encrypt.StreamEnvelope{
		EncryptedDEK: h.EncryptedDEK, NoncePrefix: h.Nonce, SegmentSize: h.Segment, PlaintextSize: plain,
		Algorithm: h.Algorithm, KeyVersion: h.KeyVersion, TenantID: tenantID.String(),
	}, e.KMSKeyID, ct, size)
	if err != nil {
		return nil, 0, err
	}
	return d, d.Size(), nil
}

// Open implements Sealer (SSREG1 blobs).
func (e *EnvelopeSealer) Open(ctx context.Context, tenantID uuid.UUID, sealed []byte) ([]byte, error) {
	h, ct, err := unpackSealed(sealed)
	if err != nil {
		return nil, err
	}
	return e.Encryption.DecryptArtifact(&encrypt.EncryptedData{
		Ciphertext: ct, EncryptedDEK: h.EncryptedDEK, Nonce: h.Nonce,
		Algorithm: h.Algorithm, KeyVersion: h.KeyVersion, TenantID: tenantID.String(),
	}, e.KMSKeyID)
}

// Secrets encrypts small secrets, such as a private key, for a tenant. Without a Sealer
// (encryption is off) they are stored as they are, like everything else.
type Secrets struct{ Sealer Sealer }

// Seal returns the form to store.
func (s Secrets) Seal(ctx context.Context, tenantID uuid.UUID, plain []byte) ([]byte, error) {
	if s.Sealer == nil {
		return plain, nil
	}
	r, err := s.Sealer.SealStream(ctx, tenantID, bytes.NewReader(plain))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// Open returns what Seal was given.
func (s Secrets) Open(ctx context.Context, tenantID uuid.UUID, stored []byte) ([]byte, error) {
	b, err := (&Service{Sealer: s.Sealer}).unsealBlob(ctx, tenantID, memoryBlob{bytes.NewReader(stored)})
	if err != nil {
		return nil, err
	}
	defer b.Close()
	return io.ReadAll(b.Reader())
}

func packHeader(magic string, h sealHeader) ([]byte, error) {
	js, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if len(magic)+len(js) > sealHeaderSize {
		return nil, errors.New("encryption envelope too large")
	}
	out := make([]byte, 0, sealHeaderSize)
	out = append(out, magic...)
	out = append(out, js...)
	return append(out, bytes.Repeat([]byte(" "), sealHeaderSize-len(out))...), nil
}

func parseHeader(b []byte) (sealHeader, error) {
	var h sealHeader
	if err := json.Unmarshal(bytes.TrimRight(b[len(sealMagic):sealHeaderSize], " "), &h); err != nil {
		return h, fmt.Errorf("corrupt encryption envelope: %w", err)
	}
	return h, nil
}

func unpackSealed(b []byte) (sealHeader, []byte, error) {
	if len(b) < sealHeaderSize+gcmTagSize || !bytes.HasPrefix(b, []byte(sealMagic)) {
		return sealHeader{}, nil, errors.New("not a sealed blob")
	}
	h, err := parseHeader(b)
	if err != nil {
		return h, nil, err
	}
	ct := b[sealHeaderSize:]
	if int64(len(ct)) != h.Size+gcmTagSize {
		return h, nil, errors.New("sealed blob length does not match its envelope")
	}
	return h, ct, nil
}

// --- blob access through the sealer -----------------------------------------

// plainBlob is the plaintext view of a stored blob.
type plainBlob struct {
	io.ReaderAt
	size   int64
	closer io.Closer
}

func (p *plainBlob) Size() int64 { return p.size }
func (p *plainBlob) Close() error {
	if p.closer != nil {
		return p.closer.Close()
	}
	return nil
}

// Reader returns a fresh seekable reader over the plaintext.
func (p *plainBlob) Reader() *io.SectionReader { return io.NewSectionReader(p, 0, p.size) }

// putStream stores r, sealed when encryption is on.
func (s *Service) putStream(ctx context.Context, repo *models.Repository, id string, r io.Reader) error {
	if s.Sealer != nil {
		sealed, err := s.Sealer.SealStream(ctx, repo.TenantID, r)
		if err != nil {
			return fmt.Errorf("encrypt: %w", err)
		}
		r = sealed
	}
	return s.Backend.PutBlob(ctx, repo, id, r)
}

func (s *Service) putBlob(ctx context.Context, repo *models.Repository, id string, data []byte) error {
	return s.putStream(ctx, repo, id, bytes.NewReader(data))
}

// readSealHeader reads what is needed to tell a stored blob's format.
func readSealHeader(b Blob) (magic string, h sealHeader, err error) {
	if b.Size() < sealHeaderSize+gcmTagSize {
		return "", h, nil
	}
	buf := make([]byte, sealHeaderSize)
	if _, err := b.ReadAt(buf, 0); err != nil && err != io.EOF {
		return "", h, err
	}
	switch {
	case bytes.HasPrefix(buf, []byte(sealMagicV2)):
		magic = sealMagicV2
	case bytes.HasPrefix(buf, []byte(sealMagic)):
		magic = sealMagic
	default:
		return "", h, nil
	}
	h, err = parseHeader(buf)
	return magic, h, err
}

// openBlob opens a blob's plaintext for streaming. The caller closes it.
func (s *Service) openBlob(ctx context.Context, repo *models.Repository, id string) (*plainBlob, error) {
	b, err := s.Backend.OpenBlob(ctx, repo, id)
	if err != nil {
		return nil, err
	}
	return s.unsealBlob(ctx, repo.TenantID, b)
}

// unsealBlob gives access to the plaintext of b, which it closes on failure.
func (s *Service) unsealBlob(ctx context.Context, tenantID uuid.UUID, b Blob) (*plainBlob, error) {
	magic, h, err := readSealHeader(b)
	if err != nil {
		b.Close()
		return nil, err
	}
	if magic == "" {
		return &plainBlob{ReaderAt: b, size: b.Size(), closer: b}, nil // stored before encryption was enabled
	}
	if s.Sealer == nil {
		b.Close()
		return nil, errors.New("blob is encrypted but no encryption service is configured")
	}
	if magic == sealMagicV2 {
		ct := io.NewSectionReader(b, sealHeaderSize, b.Size()-sealHeaderSize)
		ra, size, err := s.Sealer.OpenStream(ctx, tenantID, h, ct, ct.Size())
		if err != nil {
			b.Close()
			return nil, fmt.Errorf("decrypt: %w", err)
		}
		return &plainBlob{ReaderAt: ra, size: size, closer: b}, nil
	}
	// SSREG1: whole-blob GCM
	defer b.Close()
	if b.Size() > maxLegacySealed {
		return nil, errors.New("blob uses the legacy encryption format and is too large to decrypt; push it again")
	}
	sealed := make([]byte, b.Size())
	if _, err := b.ReadAt(sealed, 0); err != nil && err != io.EOF {
		return nil, err
	}
	plain, err := s.Sealer.Open(ctx, tenantID, sealed)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	return &plainBlob{ReaderAt: bytes.NewReader(plain), size: int64(len(plain))}, nil
}

// getBlob reads a whole blob's plaintext. Only for small documents
// (manifests, configs); stream everything else with openBlob.
func (s *Service) getBlob(ctx context.Context, repo *models.Repository, id string) ([]byte, error) {
	b, err := s.openBlob(ctx, repo, id)
	if err != nil {
		return nil, err
	}
	defer b.Close()
	return io.ReadAll(b.Reader())
}

// blobSize returns the plaintext size of a blob from its header alone, with
// no decryption or key access.
func (s *Service) blobSize(ctx context.Context, repo *models.Repository, id string) (int64, error) {
	b, err := s.Backend.OpenBlob(ctx, repo, id)
	if err != nil {
		return 0, err
	}
	defer b.Close()
	magic, h, err := readSealHeader(b)
	switch {
	case err != nil:
		return 0, err
	case magic == sealMagicV2:
		return encrypt.StreamPlaintextSize(b.Size()-sealHeaderSize, h.Segment)
	case magic == sealMagic:
		return b.Size() - sealHeaderSize - gcmTagSize, nil
	}
	return b.Size(), nil
}
