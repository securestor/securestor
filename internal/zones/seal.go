package zones

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/storage"
)

// A file in an object store zone is one object:
//
//	"SSZ1" | length of the sealed header (uint32) | nonce (12) | sealed header | content
//
// The header says whose file it is and has the file's own key. It is encrypted
// with the zone's key and padded, so the store learns nothing from it. The
// content is encrypted in segments with the file's key (encrypt/stream.go).
// Both are bound to the object key, so that swapped objects do not open.
const (
	sealMagic   = "SSZ1"
	headerFixed = len(sealMagic) + 4 + 12
	headerPad   = 512
	headerMax   = 64 << 10
)

type header struct {
	TenantID     string `json:"t"`
	RepositoryID string `json:"r"`
	StorageID    string `json:"s"`
	Key          []byte `json:"k"`
	Nonce        []byte `json:"n"`
	Segment      int    `json:"g"`
}

func zoneCipher(zoneKey []byte) (cipher.AEAD, error) {
	if len(zoneKey) != 32 {
		return nil, errors.New("the zone's key is damaged")
	}
	block, err := aes.NewCipher(zoneKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func contentAAD(k storage.BlobKey, objectKey string) []byte {
	raw, _ := json.Marshal([]string{sealMagic, k.TenantID, k.RepositoryID, k.ArtifactID, objectKey})
	return raw
}

// seal returns the object for a file.
func seal(zoneKey []byte, k storage.BlobKey, objectKey string, src io.Reader) (io.Reader, error) {
	aead, err := zoneCipher(zoneKey)
	if err != nil {
		return nil, err
	}
	dek := make([]byte, 32)
	nonce := make([]byte, 12)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	content, env, err := encrypt.EncryptStreamWithKey(dek, contentAAD(k, objectKey), src)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(header{k.TenantID, k.RepositoryID, k.ArtifactID, dek, env.NoncePrefix, env.SegmentSize})
	clear(dek)
	if err != nil {
		return nil, err
	}
	raw = append(raw, bytes.Repeat([]byte(" "), (headerPad-len(raw)%headerPad)%headerPad)...)
	sealed := aead.Seal(nil, nonce, raw, []byte(objectKey))
	if len(sealed) > headerMax {
		return nil, errors.New("the name of the file is too long")
	}
	head := append([]byte(sealMagic), binary.BigEndian.AppendUint32(nil, uint32(len(sealed)))...)
	head = append(append(head, nonce...), sealed...)
	return io.MultiReader(bytes.NewReader(head), content), nil
}

// opened is the content of a sealed object.
type opened struct {
	*encrypt.DecryptingReaderAt
	obj *storage.ObjectReader
}

func (o *opened) Close() error { return o.obj.Close() }

type offsetReader struct {
	r   io.ReaderAt
	off int64
}

func (o offsetReader) ReadAt(p []byte, off int64) (int, error) { return o.r.ReadAt(p, off+o.off) }

// unseal opens an object of the zone and checks that it is the file k, of size
// bytes. Reading it from start to end takes one request to the store.
func unseal(ctx context.Context, store storage.ObjectStore, zoneKey []byte, k storage.BlobKey, objectKey string, size int64) (*opened, error) {
	obj := storage.NewObjectReader(ctx, store, objectKey, math.MaxInt64)
	out, err := unsealFrom(obj, size, zoneKey, k, objectKey)
	if err != nil {
		obj.Close()
		return nil, err
	}
	return out, nil
}

var errNotSealed = errors.New("the object is damaged or was not written by this zone")

func unsealFrom(obj *storage.ObjectReader, size int64, zoneKey []byte, k storage.BlobKey, objectKey string) (*opened, error) {
	fixed := make([]byte, headerFixed)
	if _, err := obj.ReadAt(fixed, 0); err != nil {
		return nil, err
	}
	n := int64(binary.BigEndian.Uint32(fixed[len(sealMagic):]))
	if string(fixed[:len(sealMagic)]) != sealMagic || n > headerMax {
		return nil, errNotSealed
	}
	sealed := make([]byte, n)
	if _, err := obj.ReadAt(sealed, int64(headerFixed)); err != nil {
		return nil, err
	}
	aead, err := zoneCipher(zoneKey)
	if err != nil {
		return nil, err
	}
	raw, err := aead.Open(nil, fixed[len(sealMagic)+4:], sealed, []byte(objectKey))
	if err != nil {
		return nil, errNotSealed
	}
	var h header
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, errNotSealed
	}
	if h.TenantID != k.TenantID || h.RepositoryID != k.RepositoryID || h.StorageID != k.ArtifactID {
		return nil, fmt.Errorf("%w: it is another file", errNotSealed)
	}
	start := int64(headerFixed) + n
	d, err := encrypt.DecryptStreamWithKey(h.Key, contentAAD(k, objectKey), h.Nonce, h.Segment, offsetReader{obj, start}, encrypt.StreamCiphertextSize(size, h.Segment))
	if err != nil {
		return nil, err
	}
	return &opened{d, obj}, nil
}
