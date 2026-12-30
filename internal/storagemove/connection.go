// Package storagemove connects an object store from the Storage page and moves
// the artifacts there from the servers' disks.
//
// The steps are: connect (tested and saved, nothing else changes), copy (while
// the servers keep working), switch. The switch copies what is new, pauses
// uploads and deletions on every server, copies the rest, and marks the store
// as the one to use. Servers use it from their next start; until then those
// still running keep serving downloads from their disk and refuse uploads. So
// no server can write to the old store once the last copy has begun. The files
// on disk are not deleted.
//
// BLOB_BACKEND, also "local", overrides all of this.
package storagemove

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/storage"
)

// States of a connection.
const (
	StateConnected = "connected"
	StateCopying   = "copying"
	StateReady     = "ready" // copied; new uploads are copied by the switch
	StateSwitching = "switching"
	StateSwitched  = "switched"
)

// Settings describe an object store, without secrets.
type Settings struct {
	Backend    string `json:"backend"`
	Bucket     string `json:"bucket"`
	Prefix     string `json:"prefix,omitempty"`
	Region     string `json:"region,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	PathStyle  bool   `json:"path_style,omitempty"`
	SSE        string `json:"sse,omitempty"`
	KMSKeyID   string `json:"kms_key_id,omitempty"`
	AccountURL string `json:"account_url,omitempty"`
}

type secrets struct {
	AccessKeyID      string `json:"access_key_id,omitempty"`
	SecretAccessKey  string `json:"secret_access_key,omitempty"`
	GCSCredentials   string `json:"gcs_credentials,omitempty"`
	ConnectionString string `json:"connection_string,omitempty"`
}

func split(c storage.ObjectStoreCheck) (Settings, secrets) {
	return Settings{Backend: c.Backend, Bucket: c.Bucket, Prefix: strings.Trim(c.Prefix, "/"), Region: c.Region, Endpoint: c.Endpoint,
			PathStyle: c.ForcePathStyle, SSE: c.SSE, KMSKeyID: c.KMSKeyID, AccountURL: c.AccountURL},
		secrets{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, GCSCredentials: c.GCSCredentials, ConnectionString: c.ConnectionString}
}

func join(s Settings, k secrets) storage.ObjectStoreCheck {
	part, _ := strconv.Atoi(os.Getenv("BLOB_PART_SIZE_MB"))
	return storage.ObjectStoreCheck{
		ObjectStoreConfig: storage.ObjectStoreConfig{Backend: s.Backend, Bucket: s.Bucket, Prefix: s.Prefix, Region: s.Region, Endpoint: s.Endpoint,
			ForcePathStyle: s.PathStyle, SSE: s.SSE, KMSKeyID: s.KMSKeyID, AccountURL: s.AccountURL, ConnectionString: k.ConnectionString, PartSizeMB: part},
		AccessKeyID: k.AccessKeyID, SecretAccessKey: k.SecretAccessKey, GCSCredentials: k.GCSCredentials,
	}
}

// Sealer encrypts the credentials in the database. With a nil KMS there is no
// safe way to keep them, so only the server's own identity can be used.
type Sealer struct {
	KMS   encrypt.KMSClient
	KeyID string
}

const sealedPrefix = "kms1:"

func (s Sealer) seal(k secrets) (string, error) {
	if k == (secrets{}) {
		return "", nil
	}
	if s.KMS == nil {
		return "", refuse("Keys cannot be saved, because this server runs with the test key service (ENCRYPTION_MODE=mock) and could not protect them. Use the server's own identity, or set up a key service first.")
	}
	raw, err := json.Marshal(k)
	if err != nil {
		return "", err
	}
	sealed, err := s.KMS.Encrypt(s.KeyID, raw)
	if err != nil {
		return "", fmt.Errorf("encrypt the storage credentials: %w", err)
	}
	return sealedPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func (s Sealer) open(stored string) (k secrets, err error) {
	if stored == "" {
		return k, nil
	}
	encoded, ok := strings.CutPrefix(stored, sealedPrefix)
	if !ok || s.KMS == nil {
		return k, errors.New("the storage credentials cannot be decrypted with this server's key service")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return k, fmt.Errorf("decrypt the storage credentials: %w", err)
	}
	plain, err := s.KMS.Decrypt(s.KeyID, raw)
	if err != nil {
		return k, fmt.Errorf("decrypt the storage credentials: %w", err)
	}
	return k, json.Unmarshal(plain, &k)
}

// connection is the row in the database.
type connection struct {
	ID                 uuid.UUID
	Settings           Settings
	sealed             string
	State              string
	RunID              uuid.UUID
	Paused             bool
	CopiedSince        time.Time
	Total, Done        int64
	Copied, Bytes      int64
	Unreadable         int
	UnreadableAccepted int
	UnreadableExamples []string
	LastError          string
	CreatedBy          string
	CreatedAt          time.Time
	SwitchedAt         *time.Time
}

func load(ctx context.Context, db *sql.DB) (*connection, error) {
	var c connection
	var settings, examples []byte
	var since sql.NullTime
	err := db.QueryRowContext(database.WithSystemScope(ctx), `SELECT connection_id, settings, secrets, state, run_id, paused, copied_since, files_total, files_done,
		files_copied, bytes_copied, unreadable, unreadable_accepted, unreadable_examples, last_error, created_by, created_at, switched_at FROM storage_connection`).
		Scan(&c.ID, &settings, &c.sealed, &c.State, &c.RunID, &c.Paused, &since, &c.Total, &c.Done, &c.Copied, &c.Bytes,
			&c.Unreadable, &c.UnreadableAccepted, &examples, &c.LastError, &c.CreatedBy, &c.CreatedAt, &c.SwitchedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load the storage connection: %w", err)
	}
	c.CopiedSince = since.Time
	if err := json.Unmarshal(settings, &c.Settings); err != nil {
		return nil, fmt.Errorf("storage connection settings: %w", err)
	}
	if err := json.Unmarshal(examples, &c.UnreadableExamples); err != nil {
		return nil, err
	}
	return &c, nil
}

// SetInEnvironment reports whether the server's own settings decide about the
// storage. "local" does, too: it brings a server back to its disks when the
// connected store is lost.
func SetInEnvironment() bool { return strings.TrimSpace(os.Getenv("BLOB_BACKEND")) != "" }

// Active returns the connected store that the server must use, or nil when the
// artifacts are not there (yet).
func Active(ctx context.Context, db *sql.DB, s Sealer) (*storage.ObjectStoreCheck, error) {
	if SetInEnvironment() {
		return nil, nil
	}
	c, err := load(ctx, db)
	if err != nil || c == nil || c.State != StateSwitched {
		return nil, err
	}
	k, err := s.open(c.sealed)
	if err != nil {
		return nil, err
	}
	out := join(c.Settings, k)
	return &out, nil
}

// InUse reports whether the artifacts are in a connected object store.
func InUse(ctx context.Context, db *sql.DB) (bool, error) {
	if SetInEnvironment() {
		return false, nil
	}
	c, err := load(ctx, db)
	return c != nil && c.State == StateSwitched, err
}

// Refused is an error whose text is for the person who asked.
type Refused struct{ Message string }

func (e *Refused) Error() string { return e.Message }

func refuse(format string, args ...any) error { return &Refused{fmt.Sprintf(format, args...)} }
