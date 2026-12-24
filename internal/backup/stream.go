// Package backup makes encrypted, verifiable backups of the database and the
// blob store, and restores them.
package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Encrypted stream format (one per backup part):
//
//	magic "SSBK" | version 1 | 8-byte random nonce prefix
//	then chunks: 4-byte big-endian ciphertext length | ciphertext
//
// Each chunk holds up to ChunkSize plaintext bytes sealed with AES-256-GCM.
// The nonce is prefix || 4-byte chunk counter, and the additional data binds
// the part's label and whether the chunk is the last one. Reordered, dropped
// or truncated chunks therefore fail to open, and memory use stays at one
// chunk however large the part is (STREAM construction, Hoang et al. 2015).

const (
	ChunkSize   = 64 << 10
	magic       = "SSBK"
	formatV1    = 1
	prefixSize  = 8
	maxChunkLen = ChunkSize + 16 // tag
)

var ErrCorrupt = errors.New("backup: encrypted stream is corrupt, truncated or was made with another key")

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("backup: data key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func chunkNonce(prefix []byte, counter uint32) []byte {
	n := make([]byte, 12)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[8:], counter)
	return n
}

func chunkAAD(label string, last bool) []byte {
	flag := byte(0)
	if last {
		flag = 1
	}
	return append([]byte(label), 0, flag)
}

// Encrypter is an io.WriteCloser; Close seals the final chunk and must be called.
type Encrypter struct {
	w       io.Writer
	aead    cipher.AEAD
	prefix  []byte
	label   string
	buf     []byte
	counter uint32
	closed  bool
}

// NewEncrypter writes the header to w and returns a writer that encrypts into it.
func NewEncrypter(w io.Writer, key []byte, label string) (*Encrypter, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	prefix := make([]byte, prefixSize)
	if _, err := rand.Read(prefix); err != nil {
		return nil, err
	}
	header := append([]byte(magic), formatV1)
	header = append(header, prefix...)
	if _, err := w.Write(header); err != nil {
		return nil, err
	}
	return &Encrypter{w: w, aead: aead, prefix: prefix, label: label, buf: make([]byte, 0, ChunkSize)}, nil
}

func (e *Encrypter) Write(p []byte) (int, error) {
	if e.closed {
		return 0, errors.New("backup: write after close")
	}
	n := 0
	for len(p) > 0 {
		// Keep a full chunk buffered until more data arrives, so the final
		// chunk is always sealed by Close with the "last" flag.
		if len(e.buf) == ChunkSize {
			if err := e.seal(false); err != nil {
				return n, err
			}
		}
		k := copy(e.buf[len(e.buf):ChunkSize], p)
		e.buf = e.buf[:len(e.buf)+k]
		p = p[k:]
		n += k
	}
	return n, nil
}

func (e *Encrypter) seal(last bool) error {
	if e.counter == ^uint32(0) {
		return errors.New("backup: part too large")
	}
	ct := e.aead.Seal(nil, chunkNonce(e.prefix, e.counter), e.buf, chunkAAD(e.label, last))
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(ct)))
	if _, err := e.w.Write(l[:]); err != nil {
		return err
	}
	if _, err := e.w.Write(ct); err != nil {
		return err
	}
	e.counter++
	e.buf = e.buf[:0]
	return nil
}

// Close seals the last chunk (possibly empty). It does not close the underlying writer.
func (e *Encrypter) Close() error {
	if e.closed {
		return nil
	}
	e.closed = true
	return e.seal(true)
}

// Decrypter is an io.Reader over an encrypted stream. It returns ErrCorrupt
// rather than io.EOF when the stream ends before its last chunk.
type Decrypter struct {
	r       io.Reader
	aead    cipher.AEAD
	prefix  []byte
	label   string
	counter uint32
	buf     []byte
	done    bool
}

// NewDecrypter reads the header from r.
func NewDecrypter(r io.Reader, key []byte, label string) (*Decrypter, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	header := make([]byte, len(magic)+1+prefixSize)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, ErrCorrupt
	}
	if string(header[:len(magic)]) != magic || header[len(magic)] != formatV1 {
		return nil, fmt.Errorf("backup: not a SecureStor backup stream (or an unsupported version)")
	}
	return &Decrypter{r: r, aead: aead, prefix: header[len(magic)+1:], label: label}, nil
}

func (d *Decrypter) Read(p []byte) (int, error) {
	for len(d.buf) == 0 {
		if d.done {
			return 0, io.EOF
		}
		if err := d.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, d.buf)
	d.buf = d.buf[n:]
	return n, nil
}

func (d *Decrypter) next() error {
	var l [4]byte
	if _, err := io.ReadFull(d.r, l[:]); err != nil {
		return ErrCorrupt
	}
	size := binary.BigEndian.Uint32(l[:])
	if size < 16 || size > maxChunkLen {
		return ErrCorrupt
	}
	ct := make([]byte, size)
	if _, err := io.ReadFull(d.r, ct); err != nil {
		return ErrCorrupt
	}
	nonce := chunkNonce(d.prefix, d.counter)
	if pt, err := d.aead.Open(nil, nonce, ct, chunkAAD(d.label, false)); err == nil {
		d.buf, d.counter = pt, d.counter+1
		return nil
	}
	pt, err := d.aead.Open(nil, nonce, ct, chunkAAD(d.label, true))
	if err != nil {
		return ErrCorrupt
	}
	// Nothing may follow the last chunk
	var extra [1]byte
	if n, _ := d.r.Read(extra[:]); n > 0 {
		return ErrCorrupt
	}
	d.buf, d.done = pt, true
	return nil
}
