package registry

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/models"
)

// hfTar is a commit as one tar file, for scans and for downloads in the web interface. It is not
// stored: each part is read from where the files are.
type hfTar struct {
	*io.SectionReader
	open  func(digest string) (*plainBlob, error)
	parts []hfTarPart

	mu      sync.Mutex
	digest  string // of current
	current *plainBlob
}

// hfTarPart is a header with the padding before it, or a file.
type hfTarPart struct {
	offset, size int64
	data         []byte
	digest       string
}

func (s *Service) hfOpenTar(ctx context.Context, repo *models.Repository, a *models.Artifact) (*hfTar, error) {
	m, err := s.hfFiles(ctx, repo, a)
	if err != nil {
		return nil, err
	}
	t := &hfTar{open: func(digest string) (*plainBlob, error) { return s.openBlob(ctx, repo, blobID(digest)) }}
	var size int64
	add := func(p hfTarPart) {
		if p.offset = size; p.size > 0 {
			t.parts = append(t.parts, p)
			size += p.size
		}
	}
	modified, err := time.Parse(time.RFC3339, m.Time)
	if err != nil {
		modified = time.Unix(0, 0)
	}
	for _, f := range m.Files {
		var head bytes.Buffer
		head.Write(make([]byte, (512-size%512)%512))
		if err := tar.NewWriter(&head).WriteHeader(&tar.Header{Name: f.Path, Mode: 0o644, Size: f.Size, Typeflag: tar.TypeReg, ModTime: modified}); err != nil {
			return nil, err
		}
		add(hfTarPart{size: int64(head.Len()), data: head.Bytes()})
		add(hfTarPart{size: f.Size, digest: f.digest()})
	}
	end := make([]byte, (512-size%512)%512+1024)
	add(hfTarPart{size: int64(len(end)), data: end})
	t.SectionReader = io.NewSectionReader(hfTarReader{t}, 0, size)
	return t, nil
}

// ReadAt is the SectionReader's, which calls hfTarReader.
type hfTarReader struct{ t *hfTar }

func (r hfTarReader) ReadAt(p []byte, off int64) (int, error) {
	t, n := r.t, 0
	i := sort.Search(len(t.parts), func(i int) bool { return t.parts[i].offset+t.parts[i].size > off })
	for ; i < len(t.parts) && n < len(p); i++ {
		part := t.parts[i]
		at := off + int64(n) - part.offset
		want := p[n:min(int64(len(p)), int64(n)+part.size-at)]
		if part.digest == "" {
			n += copy(want, part.data[at:])
			continue
		}
		got, err := t.readFile(part, want, at)
		if n += got; got < len(want) {
			if err == nil || err == io.EOF {
				err = fmt.Errorf("file %s is shorter than %d bytes", part.digest, part.size)
			}
			return n, err
		}
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (t *hfTar) readFile(part hfTarPart, p []byte, at int64) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.digest != part.digest {
		blob, err := t.open(part.digest)
		if err != nil {
			return 0, fmt.Errorf("file %s: %w", part.digest, err)
		}
		if t.current != nil {
			t.current.Close()
		}
		t.current, t.digest = blob, part.digest
	}
	return t.current.ReadAt(p, at)
}

// Close closes the file that was read last.
func (t *hfTar) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.current == nil {
		return nil
	}
	b := t.current
	t.current, t.digest = nil, ""
	return b.Close()
}

// Content is the readable content of an artifact.
type Content interface {
	io.ReadSeeker
	io.ReaderAt
	io.Closer
	Size() int64
}

// OpenContent opens what a download in the web interface gives for an artifact that a package
// client published: the stored file, decrypted, or a commit of a model or dataset as one tar
// file. The artifact's checksum is not that of the tar file (packed). ok is false for files that
// were uploaded in other ways.
func (s *Service) OpenContent(ctx context.Context, a *models.Artifact) (content Content, packed, ok bool, err error) {
	if !pushedImage(a) {
		return nil, false, false, nil
	}
	repo := &models.Repository{ID: a.RepositoryID, TenantID: a.TenantID, Type: a.Type}
	if isHFCommit(a) {
		t, err := s.hfOpenTar(ctx, repo, a)
		if err != nil {
			return nil, true, true, err
		}
		return t, true, true, nil
	}
	b, err := s.openArtifact(ctx, repo, a)
	if err != nil {
		return nil, false, true, err
	}
	return blobContent{b.Reader(), b}, false, true, nil
}

type blobContent struct {
	*io.SectionReader
	io.Closer
}
