package storage

// Striped erasure coding (format 2): blobs are streamed through Reed-Solomon
// one stripe at a time, so memory use is bounded by the stripe size instead of
// the blob size, and any byte range can be read without decoding the rest.
//
// A stripe holds DataShards*BlockSize bytes of the blob. It is encoded into
// DataShards+ParityShards blocks of BlockSize bytes; block i of every stripe is
// appended to shard file i, followed by the block's SHA-256:
//
//	shard-<i>-<generation>.ec = [block 0][sha256] [block 1][sha256] ...
//
// The last stripe is zero padded; the metadata records the real size. Because
// data blocks are stored as-is, a healthy read only touches the data shards;
// parity is read only when a data block is missing or fails its checksum.
//
// Every upload writes a new generation of shard files and then switches the
// metadata to it, so a replaced or failed upload never leaves a mix of old and
// new shards behind and concurrent readers keep a consistent view.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// FormatStriped is the metadata format of striped blobs. Older blobs
	// (format 0) were erasure coded as a whole and are still readable.
	FormatStriped = 2
	// DefaultBlockSize is the per-shard block size of a stripe.
	DefaultBlockSize = 256 << 10
	blockSumSize     = sha256.Size
)

// PutResult describes a stored blob.
type PutResult struct {
	Size   int64
	SHA256 string // hex
}

// ErrBlobNotFound is returned when a blob has no metadata.
var ErrBlobNotFound = errors.New("blob not found")

// validBlobKey rejects path components that could escape the storage roots.
func validBlobKey(parts ...string) error {
	for _, p := range parts {
		if p == "" || filepath.IsAbs(p) || strings.Contains(p, `\`) {
			return fmt.Errorf("invalid blob key %q", p)
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return fmt.Errorf("invalid blob key %q", p)
			}
		}
	}
	return nil
}

// --- per-blob locks ---------------------------------------------------------

type blobLock struct {
	sync.RWMutex
	refs int
}

type blobLocks struct {
	mu sync.Mutex
	m  map[string]*blobLock
}

// acquire locks key for writing (or reading) and returns the unlock function.
// Locks are held only while metadata is switched or shard files are opened,
// never while data streams.
func (l *blobLocks) acquire(key string, write bool) func() {
	l.mu.Lock()
	if l.m == nil {
		l.m = map[string]*blobLock{}
	}
	bl := l.m[key]
	if bl == nil {
		bl = &blobLock{}
		l.m[key] = bl
	}
	bl.refs++
	l.mu.Unlock()

	if write {
		bl.Lock()
	} else {
		bl.RLock()
	}
	return func() {
		if write {
			bl.Unlock()
		} else {
			bl.RUnlock()
		}
		l.mu.Lock()
		if bl.refs--; bl.refs == 0 {
			delete(l.m, key)
		}
		l.mu.Unlock()
	}
}

func blobKey(tenantID, repositoryID, artifactID string) string {
	return tenantID + "\x00" + repositoryID + "\x00" + artifactID
}

// --- write path -------------------------------------------------------------

func newGeneration() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// writeFileAtomic writes data to path through a synced temporary file and a rename.
func writeFileAtomic(path string, data []byte, suffix string) error {
	tmp := path + ".tmp-" + suffix
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

// syncDir makes a rename durable. Errors are ignored: not every platform
// supports syncing a directory.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// shardWriter appends blocks and their checksums to one shard file.
type shardWriter struct {
	f   *os.File
	buf []byte
	n   int
}

func (w *shardWriter) writeBlock(block []byte) error {
	sum := sha256.Sum256(block)
	for _, part := range [][]byte{block, sum[:]} {
		for len(part) > 0 {
			c := copy(w.buf[w.n:], part)
			w.n += c
			part = part[c:]
			if w.n == len(w.buf) {
				if err := w.flush(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (w *shardWriter) flush() error {
	if w.n == 0 {
		return nil
	}
	_, err := w.f.Write(w.buf[:w.n])
	w.n = 0
	return err
}

// Put streams r into erasure-coded storage under artifactID, replacing any
// blob stored there before. Memory use is (data+parity)*BlockSize regardless
// of the blob size. The blob becomes visible only once it is fully written.
func (bs *BlobStorage) Put(ctx context.Context, tenantID, repositoryID, artifactID string, r io.Reader) (PutResult, error) {
	if err := validBlobKey(tenantID, repositoryID, artifactID); err != nil {
		return PutResult{}, err
	}
	if bs.router != nil {
		res, copied, err := bs.router.Put(ctx, BlobKey{tenantID, repositoryID, artifactID}, r)
		if err == nil && copied {
			bs.triggerReplication(tenantID, repositoryID, artifactID)
		}
		return res, err
	}
	res, err := bs.putOwn(ctx, tenantID, repositoryID, artifactID, r)
	if err == nil {
		bs.triggerReplication(tenantID, repositoryID, artifactID)
	}
	return res, err
}

// putOwn stores a blob in this store, whatever the router says.
func (bs *BlobStorage) putOwn(ctx context.Context, tenantID, repositoryID, artifactID string, r io.Reader) (PutResult, error) {
	if bs.objects != nil {
		return bs.objPut(ctx, tenantID, repositoryID, artifactID, r)
	}
	gen, err := newGeneration()
	if err != nil {
		return PutResult{}, fmt.Errorf("failed to create blob generation: %w", err)
	}
	k, m := bs.erasureCoder.dataShards, bs.erasureCoder.parityShards
	total := k + m
	blockSize := bs.blockSize

	roots := make([]string, total)
	for i := range roots {
		roots[i] = bs.shardRoots[i%len(bs.shardRoots)]
	}
	meta := BlobMetadata{
		ArtifactID:     artifactID,
		TotalShards:    total,
		DataShards:     k,
		ParityShards:   m,
		ShardChecksums: map[int]string{},
		ShardRoots:     roots,
		Format:         FormatStriped,
		BlockSize:      blockSize,
		Generation:     gen,
	}
	if bs.existing {
		meta.ShardRoots = nil // each server may have the drive at another path
	}

	// Open every shard file of the new generation
	writers := make([]*shardWriter, total)
	paths := make([]string, total)
	abort := func() {
		for i, w := range writers {
			if w != nil {
				w.f.Close()
			}
			if paths[i] != "" {
				os.Remove(paths[i])
			}
		}
	}
	for i := 0; i < total; i++ {
		p := bs.shardPath(&meta, tenantID, repositoryID, artifactID, i)
		if err := bs.mkdirAll(filepath.Dir(p)); err != nil {
			abort()
			return PutResult{}, fmt.Errorf("failed to create shard directory: %w", err)
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			abort()
			return PutResult{}, fmt.Errorf("failed to create shard %d: %w", i, err)
		}
		paths[i] = p
		writers[i] = &shardWriter{f: f, buf: make([]byte, 64<<10)}
	}

	// Stream: read one stripe, encode, append each block to its shard
	stripe := make([]byte, total*blockSize)
	shards := make([][]byte, total)
	for i := range shards {
		shards[i] = stripe[i*blockSize : (i+1)*blockSize]
	}
	dataPart := stripe[:k*blockSize]
	sum := sha256.New()
	var size int64
	for {
		if err := ctx.Err(); err != nil {
			abort()
			return PutResult{}, err
		}
		n, rerr := io.ReadFull(r, dataPart)
		if n == 0 && rerr == io.EOF {
			break
		}
		if rerr != nil && rerr != io.ErrUnexpectedEOF {
			abort()
			return PutResult{}, fmt.Errorf("failed to read data: %w", rerr)
		}
		sum.Write(dataPart[:n])
		size += int64(n)
		clear(dataPart[n:])
		if err := bs.erasureCoder.encoder.Encode(shards); err != nil {
			abort()
			return PutResult{}, fmt.Errorf("failed to encode stripe: %w", err)
		}
		for i, w := range writers {
			if err := w.writeBlock(shards[i]); err != nil {
				abort()
				return PutResult{}, fmt.Errorf("failed to write shard %d: %w", i, err)
			}
		}
		if rerr == io.ErrUnexpectedEOF {
			break
		}
	}
	for i, w := range writers {
		err := w.flush()
		if err == nil {
			err = w.f.Sync() // durable before the metadata points at it
		}
		if err != nil {
			abort()
			return PutResult{}, fmt.Errorf("failed to write shard %d: %w", i, err)
		}
		if err := w.f.Close(); err != nil {
			writers[i] = nil
			abort()
			return PutResult{}, fmt.Errorf("failed to write shard %d: %w", i, err)
		}
		writers[i] = nil
	}

	meta.OriginalSize = int(size)
	meta.Checksum = hex.EncodeToString(sum.Sum(nil))
	meta.UploadedAt = time.Now().UTC()
	metaJSON, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		abort()
		return PutResult{}, fmt.Errorf("failed to marshal metadata: %w", err)
	}

	// Commit: switch the metadata (primary + a copy on every shard volume)
	unlock := bs.locks.acquire(blobKey(tenantID, repositoryID, artifactID), true)
	old, _ := bs.readMetadata(tenantID, repositoryID, artifactID)
	if err := bs.mkdirAll(bs.getArtifactPath(tenantID, repositoryID, artifactID)); err != nil {
		unlock()
		abort()
		return PutResult{}, fmt.Errorf("failed to create artifact directory: %w", err)
	}
	for i, p := range bs.metadataCopies(roots, tenantID, repositoryID, artifactID) {
		err := bs.mkdirAll(filepath.Dir(p))
		if err == nil {
			err = writeFileAtomic(p, metaJSON, gen)
		}
		if err != nil && i == 0 {
			unlock()
			abort()
			return PutResult{}, fmt.Errorf("failed to write metadata: %w", err)
		}
		if err != nil { // the new version is in use already
			slog.WarnContext(ctx, "a copy of a file's metadata was not written", "component", "storage", "path", p, "error", err)
		}
	}
	unlock()

	// The previous generation is unreachable now; open readers keep their files
	if old != nil {
		bs.removeShardFiles(old, tenantID, repositoryID, artifactID)
		for _, p := range bs.metadataCopies(old.ShardRoots, tenantID, repositoryID, artifactID) {
			if !containsString(bs.metadataCopies(roots, tenantID, repositoryID, artifactID), p) {
				os.Remove(p)
			}
		}
	}

	return PutResult{Size: size, SHA256: meta.Checksum}, nil
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// removeShardFiles deletes the shard files of one generation of a blob.
func (bs *BlobStorage) removeShardFiles(meta *BlobMetadata, tenantID, repositoryID, artifactID string) {
	for i := 0; i < meta.TotalShards; i++ {
		os.Remove(bs.shardPath(meta, tenantID, repositoryID, artifactID, i))
	}
}

// --- read path --------------------------------------------------------------

// Object is an open blob: an io.ReadSeekCloser and io.ReaderAt over its
// original bytes. Corrupt or missing blocks are rebuilt from parity on the fly.
// Reading it start to end also re-checks the whole-blob SHA-256.
type Object struct {
	meta  *BlobMetadata
	size  int64
	files []*os.File
	coder *ErasureCoder
	name  string
	warn  func(format string, args ...interface{})

	legacy *bytes.Reader // blobs written before striping, held in memory
	remote blobSource    // blobs in an object store

	mu sync.Mutex
	// cache: one healthy block, or every data block of a rebuilt stripe
	cacheStripe int64
	cacheBlock  int
	cacheData   []byte
	stripeCache [][]byte
	rec         []byte
	reported    []bool

	off      int64
	hashed   int64
	hasher   hash.Hash
	verified bool
}

// Open opens a stored blob for streaming and random access.
func (bs *BlobStorage) Open(ctx context.Context, tenantID, repositoryID, artifactID string) (*Object, error) {
	if err := validBlobKey(tenantID, repositoryID, artifactID); err != nil {
		return nil, err
	}
	if bs.router != nil {
		return bs.router.Open(ctx, BlobKey{tenantID, repositoryID, artifactID})
	}
	return bs.openOwn(ctx, tenantID, repositoryID, artifactID)
}

func (bs *BlobStorage) openOwn(ctx context.Context, tenantID, repositoryID, artifactID string) (*Object, error) {
	if bs.objects != nil {
		return bs.objOpen(ctx, tenantID, repositoryID, artifactID)
	}
	unlock := bs.locks.acquire(blobKey(tenantID, repositoryID, artifactID), false)
	defer unlock()

	// The lock is this server's. Another one that shares the disks can replace
	// the blob after its metadata was read here; then the new metadata is there
	generation := ""
	for try := 0; ; try++ {
		meta, err := bs.readMetadata(tenantID, repositoryID, artifactID)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBlobNotFound, err)
		}
		o, err := bs.openGeneration(meta, tenantID, repositoryID, artifactID)
		if err == nil || meta.Generation == "" || meta.Generation == generation || try > 5 {
			return o, err
		}
		generation = meta.Generation
	}
}

func (bs *BlobStorage) openGeneration(meta *BlobMetadata, tenantID, repositoryID, artifactID string) (_ *Object, err error) {
	// Object.report logs degraded shards through slog; warn only enables it.
	warn := func(format string, args ...interface{}) {}
	if meta.Format != FormatStriped {
		data, err := bs.decodeLegacy(meta, tenantID, repositoryID, artifactID)
		if err != nil {
			return nil, err
		}
		return &Object{meta: meta, size: int64(len(data)), legacy: bytes.NewReader(data), name: artifactID}, nil
	}

	coder := bs.erasureCoder
	if meta.DataShards != coder.dataShards || meta.ParityShards != coder.parityShards {
		if coder, err = NewErasureCoder(meta.DataShards, meta.ParityShards); err != nil {
			return nil, fmt.Errorf("invalid shard layout in metadata: %w", err)
		}
	}
	if meta.BlockSize <= 0 || meta.TotalShards != meta.DataShards+meta.ParityShards {
		return nil, fmt.Errorf("invalid striped metadata for %s", artifactID)
	}
	o := &Object{
		meta:        meta,
		size:        int64(meta.OriginalSize),
		files:       make([]*os.File, meta.TotalShards),
		coder:       coder,
		name:        artifactID,
		warn:        warn,
		cacheStripe: -1,
		rec:         make([]byte, meta.BlockSize+blockSumSize),
		reported:    make([]bool, meta.TotalShards),
		hasher:      sha256.New(),
	}
	available := 0
	for i := range o.files {
		f, err := os.Open(bs.shardPath(meta, tenantID, repositoryID, artifactID, i))
		if err != nil {
			o.report(i, "missing")
			continue
		}
		o.files[i] = f
		available++
	}
	if available < meta.DataShards {
		o.Close()
		return nil, fmt.Errorf("insufficient shards: need at least %d, have %d", meta.DataShards, available)
	}
	return o, nil
}

// Size is the blob's length in bytes.
func (o *Object) Size() int64 { return o.size }

// Checksum is the blob's hex SHA-256.
func (o *Object) Checksum() string { return o.meta.Checksum }

// Close releases the shard files or the object store response.
func (o *Object) Close() error {
	if o.remote != nil {
		o.remote.close()
	}
	for i, f := range o.files {
		if f != nil {
			f.Close()
			o.files[i] = nil
		}
	}
	return nil
}

func (o *Object) report(shard int, what string) {
	if o.reported != nil && !o.reported[shard] && o.warn != nil {
		o.reported[shard] = true
		slog.Warn("blob shard degraded, serving from parity", "component", "storage",
			"shard", shard, "blob", o.name, "problem", what)
	}
}

// readBlock reads block `stripe` of shard i into dst and verifies it.
func (o *Object) readBlock(stripe int64, i int, dst []byte) bool {
	f := o.files[i]
	if f == nil {
		return false
	}
	bsz := o.meta.BlockSize
	recLen := int64(bsz + blockSumSize)
	if _, err := f.ReadAt(o.rec, stripe*recLen); err != nil {
		o.report(i, "truncated or unreadable")
		return false
	}
	sum := sha256.Sum256(o.rec[:bsz])
	if !bytes.Equal(sum[:], o.rec[bsz:]) {
		o.report(i, "corrupt")
		return false
	}
	copy(dst, o.rec[:bsz])
	return true
}

// block returns data block j of a stripe, rebuilding the stripe if needed.
func (o *Object) block(stripe int64, j int) ([]byte, error) {
	if o.stripeCache != nil && o.cacheStripe == stripe {
		return o.stripeCache[j], nil
	}
	if o.cacheData != nil && o.cacheStripe == stripe && o.cacheBlock == j {
		return o.cacheData, nil
	}
	bsz := o.meta.BlockSize
	if o.cacheData == nil {
		o.cacheData = make([]byte, bsz)
	}
	if o.readBlock(stripe, j, o.cacheData) {
		o.stripeCache = nil
		o.cacheStripe, o.cacheBlock = stripe, j
		return o.cacheData, nil
	}

	// Degraded: rebuild the stripe's data blocks from any k good blocks
	shards := make([][]byte, o.meta.TotalShards)
	good := 0
	for i := range shards {
		if good >= o.meta.DataShards && i >= o.meta.DataShards {
			break
		}
		b := make([]byte, bsz)
		if o.readBlock(stripe, i, b) {
			shards[i] = b
			good++
		}
	}
	if good < o.meta.DataShards {
		return nil, fmt.Errorf("stripe %d of %s: insufficient shards (need %d, have %d)", stripe, o.name, o.meta.DataShards, good)
	}
	if err := o.coder.encoder.ReconstructData(shards); err != nil {
		return nil, fmt.Errorf("stripe %d of %s: %w", stripe, o.name, err)
	}
	o.stripeCache = shards[:o.meta.DataShards]
	o.cacheStripe = stripe
	return o.stripeCache[j], nil
}

// ReadAt implements io.ReaderAt.
func (o *Object) ReadAt(p []byte, off int64) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.readAt(p, off)
}

func (o *Object) readAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if o.legacy != nil {
		return o.legacy.ReadAt(p, off)
	}
	if o.remote != nil {
		return o.remote.readAt(p, off)
	}
	if off >= o.size {
		return 0, io.EOF
	}
	bsz := int64(o.meta.BlockSize)
	stripeLen := bsz * int64(o.meta.DataShards)
	n := 0
	for n < len(p) && off < o.size {
		stripe := off / stripeLen
		within := off % stripeLen
		j := int(within / bsz)
		blk, err := o.block(stripe, j)
		if err != nil {
			return n, err
		}
		start := within % bsz
		end := bsz
		if rem := o.size - off; rem < end-start {
			end = start + rem
		}
		c := copy(p[n:], blk[start:end])
		n += c
		off += int64(c)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// Read implements io.Reader. A complete front-to-back read also checks the
// whole-blob SHA-256 and fails at the end if it does not match.
func (o *Object) Read(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.off >= o.size {
		return 0, o.finish()
	}
	if max := o.size - o.off; int64(len(p)) > max {
		p = p[:max]
	}
	n, err := o.readAt(p, o.off)
	if o.hasher != nil && o.hashed == o.off {
		o.hasher.Write(p[:n])
		o.hashed += int64(n)
	}
	o.off += int64(n)
	if err == io.EOF {
		err = nil
	}
	if err == nil && o.off >= o.size {
		if ferr := o.finish(); ferr != io.EOF {
			return n, ferr
		}
	}
	return n, err
}

func (o *Object) finish() error {
	if o.hasher != nil && !o.verified && o.hashed == o.size {
		o.verified = true
		if got := hex.EncodeToString(o.hasher.Sum(nil)); got != o.meta.Checksum {
			return fmt.Errorf("data checksum mismatch for %s: expected %s, got %s", o.name, o.meta.Checksum, got)
		}
	}
	return io.EOF
}

// Seek implements io.Seeker.
func (o *Object) Seek(offset int64, whence int) (int64, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var abs int64
	switch whence {
	case io.SeekStart:
		abs = offset
	case io.SeekCurrent:
		abs = o.off + offset
	case io.SeekEnd:
		abs = o.size + offset
	default:
		return 0, errors.New("invalid whence")
	}
	if abs < 0 {
		return 0, errors.New("negative position")
	}
	o.off = abs
	if o.legacy != nil {
		o.legacy.Seek(abs, io.SeekStart)
	}
	return abs, nil
}

// verifyStriped returns the shards of a striped blob that are missing,
// truncated or have a corrupt block.
func (bs *BlobStorage) verifyStriped(meta *BlobMetadata, tenantID, repositoryID, artifactID string) []int {
	bsz := meta.BlockSize
	stripeLen := int64(bsz) * int64(meta.DataShards)
	stripes := (int64(meta.OriginalSize) + stripeLen - 1) / stripeLen
	recLen := int64(bsz + blockSumSize)
	rec := make([]byte, recLen)
	var bad []int
	for i := 0; i < meta.TotalShards; i++ {
		f, err := os.Open(bs.shardPath(meta, tenantID, repositoryID, artifactID, i))
		if err != nil {
			bad = append(bad, i)
			continue
		}
		ok := true
		if st, err := f.Stat(); err != nil || st.Size() != stripes*recLen {
			ok = false
		}
		for s := int64(0); ok && s < stripes; s++ {
			if _, err := f.ReadAt(rec, s*recLen); err != nil {
				ok = false
				break
			}
			sum := sha256.Sum256(rec[:bsz])
			ok = bytes.Equal(sum[:], rec[bsz:])
		}
		f.Close()
		if !ok {
			bad = append(bad, i)
		}
	}
	return bad
}
