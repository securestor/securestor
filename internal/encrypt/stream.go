package encrypt

// Streaming envelope encryption (AES-256-GCM-STREAM).
//
// The plaintext is cut into fixed-size segments, each sealed on its own with
// AES-256-GCM under a fresh per-artifact DEK (wrapped by the KMS key, as for
// whole-artifact encryption). This is the segmented-AEAD construction used by
// Tink's streaming AEAD and age:
//
//	nonce(segment i) = prefix (7 random bytes) || uint32 BE(i) || last flag (1 byte)
//	ciphertext       = seal(seg 0) || seal(seg 1) || ... || seal(seg n-1)
//
// Each sealed segment is the segment plus a 16-byte tag. The segment index in
// the nonce stops segments being reordered or swapped, and the last flag stops
// truncation: a stream cut at a segment boundary ends in a segment that was
// not sealed as last, so it fails to open. Encryption needs one segment of
// memory, and any plaintext range can be decrypted on its own.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	// StreamAlgorithm names the segmented format in artifact metadata.
	StreamAlgorithm = "AES-256-GCM-STREAM"
	// StreamSegmentSize is the plaintext size of every segment but the last.
	StreamSegmentSize = 64 << 10
	streamPrefixSize  = 7
	streamTagSize     = 16
	maxStreamSegments = 1 << 32
)

// StreamEnvelope is what must be stored with a stream-encrypted artifact to
// decrypt it. PlaintextSize is known once the encrypting reader is drained.
type StreamEnvelope struct {
	EncryptedDEK  []byte
	NoncePrefix   []byte
	SegmentSize   int
	PlaintextSize int64
	Algorithm     string
	KeyVersion    int
	TenantID      string
	EncryptedAt   int64
}

// StreamCiphertextSize is the ciphertext length for a plaintext length.
func StreamCiphertextSize(plaintext int64, segment int) int64 {
	segs := (plaintext + int64(segment) - 1) / int64(segment)
	if segs == 0 {
		segs = 1 // an empty stream is one empty final segment
	}
	return plaintext + segs*streamTagSize
}

// streamPlaintextSize inverts StreamCiphertextSize.
func streamPlaintextSize(ciphertext int64, segment int) (plain int64, segs int64, err error) {
	sealed := int64(segment + streamTagSize)
	segs = (ciphertext + sealed - 1) / sealed
	if segs == 0 || ciphertext-(segs-1)*sealed < streamTagSize {
		return 0, 0, errors.New("encrypted stream is truncated")
	}
	if segs > maxStreamSegments {
		return 0, 0, errors.New("encrypted stream is too long")
	}
	return ciphertext - segs*streamTagSize, segs, nil
}

func streamNonce(prefix []byte, i int64, last bool) []byte {
	n := make([]byte, 12)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[streamPrefixSize:], uint32(i))
	if last {
		n[11] = 1
	}
	return n
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EncryptingReader yields the ciphertext of its source.
type EncryptingReader struct {
	src     io.Reader
	aead    cipher.AEAD
	env     *StreamEnvelope
	aad     []byte
	plain   []byte
	peek    []byte // one byte read ahead to find the last segment
	hasPeek bool
	out     []byte
	outPos  int
	index   int64
	done    bool
	err     error
}

// EncryptStreaming wraps a fresh DEK with the KMS key and returns a reader of
// the ciphertext of src. The envelope's PlaintextSize is set when the reader
// reaches EOF; store the envelope only after that.
func (s *EncryptionService) EncryptStreaming(tenantID string, src io.Reader, kekKeyID string) (*EncryptingReader, *StreamEnvelope, error) {
	if tenantID == "" {
		return nil, nil, errors.New("tenant ID required for encryption")
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, fmt.Errorf("failed to generate DEK: %w", err)
	}
	defer zeroBytes(dek)
	wrapped, err := s.kmsClient.Encrypt(kekKeyID, dek)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encrypt DEK: %w", err)
	}
	r, env, err := EncryptStreamWithKey(dek, []byte(tenantID), src)
	if err != nil {
		return nil, nil, err
	}
	env.EncryptedDEK, env.TenantID = wrapped, tenantID
	return r, env, nil
}

// EncryptStreamWithKey encrypts src like EncryptStreaming, with a key of the
// caller. Use every key for one stream only. aad is authenticated with every
// segment. The envelope has no EncryptedDEK and no TenantID.
func EncryptStreamWithKey(dek, aad []byte, src io.Reader) (*EncryptingReader, *StreamEnvelope, error) {
	aead, err := newGCM(dek)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	prefix := make([]byte, streamPrefixSize)
	if _, err := rand.Read(prefix); err != nil {
		return nil, nil, fmt.Errorf("failed to generate nonce: %w", err)
	}
	env := &StreamEnvelope{
		NoncePrefix: prefix,
		SegmentSize: StreamSegmentSize,
		Algorithm:   StreamAlgorithm,
		KeyVersion:  1,
		EncryptedAt: currentUnixTimestamp(),
	}
	return &EncryptingReader{
		src:   src,
		aead:  aead,
		env:   env,
		aad:   append([]byte(nil), aad...),
		plain: make([]byte, StreamSegmentSize),
		peek:  make([]byte, 1),
		out:   make([]byte, 0, StreamSegmentSize+streamTagSize),
	}, env, nil
}

// Read implements io.Reader.
func (e *EncryptingReader) Read(p []byte) (int, error) {
	for e.outPos == len(e.out) {
		if e.err != nil {
			return 0, e.err
		}
		if e.done {
			return 0, io.EOF
		}
		e.err = e.sealNext()
	}
	n := copy(p, e.out[e.outPos:])
	e.outPos += n
	return n, nil
}

func (e *EncryptingReader) sealNext() error {
	n := 0
	if e.hasPeek {
		e.plain[0] = e.peek[0]
		n, e.hasPeek = 1, false
	}
	m, err := io.ReadFull(e.src, e.plain[n:])
	n += m
	last := false
	switch err {
	case nil:
		// Full segment: it is the last one only if nothing follows
		k, perr := io.ReadFull(e.src, e.peek)
		switch {
		case k == 1:
			e.hasPeek = true
		case perr == io.EOF:
			last = true
		default:
			return fmt.Errorf("read plaintext: %w", perr)
		}
	case io.EOF, io.ErrUnexpectedEOF:
		last = true
	default:
		return fmt.Errorf("read plaintext: %w", err)
	}
	if e.index >= maxStreamSegments {
		return errors.New("plaintext too large for one encrypted stream")
	}
	e.out = e.aead.Seal(e.out[:0], streamNonce(e.env.NoncePrefix, e.index, last), e.plain[:n], e.aad)
	e.outPos = 0
	e.index++
	e.env.PlaintextSize += int64(n)
	if last {
		e.done = true
		zeroBytes(e.plain)
	}
	return nil
}

// DecryptingReaderAt decrypts any range of a stream-encrypted artifact.
type DecryptingReaderAt struct {
	src     io.ReaderAt
	aead    cipher.AEAD
	prefix  []byte
	aad     []byte
	segment int64
	segs    int64
	size    int64

	mu       sync.Mutex
	cacheIdx int64
	cache    []byte
	sealed   []byte
}

// DecryptStreaming opens ciphertext (ciphertextSize bytes from src) for
// random-access decryption. Every segment is authenticated before use.
func (s *EncryptionService) DecryptStreaming(env *StreamEnvelope, kekKeyID string, src io.ReaderAt, ciphertextSize int64) (*DecryptingReaderAt, error) {
	if env == nil || env.TenantID == "" {
		return nil, errors.New("tenant ID required for decryption")
	}
	if env.Algorithm != StreamAlgorithm {
		return nil, fmt.Errorf("unsupported stream algorithm %q", env.Algorithm)
	}
	if env.SegmentSize <= 0 || env.SegmentSize > 16<<20 || len(env.NoncePrefix) != streamPrefixSize {
		return nil, errors.New("invalid stream encryption parameters")
	}
	plain, _, err := streamPlaintextSize(ciphertextSize, env.SegmentSize)
	if err != nil {
		return nil, err
	}
	if plain != env.PlaintextSize {
		return nil, fmt.Errorf("encrypted stream length does not match its envelope (%d != %d bytes)", plain, env.PlaintextSize)
	}
	dek, err := s.kmsClient.Decrypt(kekKeyID, env.EncryptedDEK)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt DEK: %w", err)
	}
	defer zeroBytes(dek)
	return DecryptStreamWithKey(dek, []byte(env.TenantID), env.NoncePrefix, env.SegmentSize, src, ciphertextSize)
}

// DecryptStreamWithKey opens what EncryptStreamWithKey made, for random access.
func DecryptStreamWithKey(dek, aad, noncePrefix []byte, segmentSize int, src io.ReaderAt, ciphertextSize int64) (*DecryptingReaderAt, error) {
	if segmentSize <= 0 || segmentSize > 16<<20 || len(noncePrefix) != streamPrefixSize {
		return nil, errors.New("invalid stream encryption parameters")
	}
	plain, segs, err := streamPlaintextSize(ciphertextSize, segmentSize)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(dek)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	return &DecryptingReaderAt{
		src:      src,
		aead:     aead,
		prefix:   append([]byte(nil), noncePrefix...),
		aad:      append([]byte(nil), aad...),
		segment:  int64(segmentSize),
		segs:     segs,
		size:     plain,
		cacheIdx: -1,
		sealed:   make([]byte, segmentSize+streamTagSize),
	}, nil
}

// Size is the plaintext length.
func (d *DecryptingReaderAt) Size() int64 { return d.size }

func (d *DecryptingReaderAt) open(i int64) ([]byte, error) {
	if i == d.cacheIdx {
		return d.cache, nil
	}
	sealedLen := d.segment + streamTagSize
	n := sealedLen
	if i == d.segs-1 {
		n = d.size - i*d.segment + streamTagSize
	}
	buf := d.sealed[:n]
	if _, err := d.src.ReadAt(buf, i*sealedLen); err != nil && !(err == io.EOF && int64(len(buf)) == n) {
		return nil, fmt.Errorf("read encrypted segment %d: %w", i, err)
	}
	plain, err := d.aead.Open(d.cache[:0], streamNonce(d.prefix, i, i == d.segs-1), buf, d.aad)
	if err != nil {
		d.cacheIdx = -1
		return nil, fmt.Errorf("decryption failed at segment %d (tampering detected or wrong key)", i)
	}
	d.cache, d.cacheIdx = plain, i
	return plain, nil
}

// ReadAt implements io.ReaderAt.
func (d *DecryptingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cache == nil {
		d.cache = make([]byte, 0, d.segment)
	}
	if off >= d.size {
		if d.size == 0 && d.cacheIdx != 0 {
			// Authenticate even an empty stream before reporting EOF
			if _, err := d.open(0); err != nil {
				return 0, err
			}
		}
		return 0, io.EOF
	}
	n := 0
	for n < len(p) && off < d.size {
		seg, err := d.open(off / d.segment)
		if err != nil {
			return n, err
		}
		c := copy(p[n:], seg[off%d.segment:])
		n += c
		off += int64(c)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// StreamPlaintextSize is the plaintext length of a stream of ciphertext bytes,
// derived without the key (the stream is still authenticated when read).
func StreamPlaintextSize(ciphertext int64, segment int) (int64, error) {
	if segment <= 0 {
		return 0, errors.New("invalid segment size")
	}
	plain, _, err := streamPlaintextSize(ciphertext, segment)
	return plain, err
}
