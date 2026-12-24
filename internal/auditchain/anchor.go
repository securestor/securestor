package auditchain

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/google/uuid"
)

// Anchor keeps a copy of every signed checkpoint outside the database. The
// chain and the checkpoints table can be rewritten together by someone with
// database access, deleting the newest entries and the checkpoints that cover
// them; the anchor still has those checkpoints, so Verify reports the loss.
type Anchor interface {
	Record(cp Checkpoint) error
	Load(tenant uuid.UUID) ([]Checkpoint, error)
}

// FileAnchor appends checkpoints as JSON lines to a file. Put it on storage
// the database cannot reach, ideally append-only or write-once (a separate
// volume, an NFS export with no delete, an object-lock bucket mount).
type FileAnchor struct {
	path string
	mu   sync.Mutex
}

// NewFileAnchor creates the anchor, and its directory if needed.
func NewFileAnchor(path string) (*FileAnchor, error) {
	if path == "" {
		return nil, errors.New("anchor file path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit anchor directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit anchor file: %w", err)
	}
	f.Close()
	return &FileAnchor{path: path}, nil
}

// Record appends one checkpoint and syncs it to disk.
func (a *FileAnchor) Record(cp Checkpoint) error {
	line, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// Load returns the anchored checkpoints of a tenant, oldest first.
func (a *FileAnchor) Load(tenant uuid.UUID) ([]Checkpoint, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.Open(a.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Checkpoint
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var cp Checkpoint
		if json.Unmarshal(sc.Bytes(), &cp) != nil || cp.TenantID != tenant {
			continue
		}
		out = append(out, cp)
	}
	return out, sc.Err()
}

// latestAnchored returns the newest anchored checkpoint of every tenant.
func (a *FileAnchor) latestAnchored() (map[uuid.UUID]Checkpoint, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.Open(a.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[uuid.UUID]Checkpoint{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var cp Checkpoint
		if json.Unmarshal(sc.Bytes(), &cp) != nil {
			continue
		}
		if prev, ok := out[cp.TenantID]; !ok || cp.Seq > prev.Seq {
			out[cp.TenantID] = cp
		}
	}
	return out, sc.Err()
}
