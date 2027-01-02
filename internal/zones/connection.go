package zones

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/storage"
)

// Settings describe an object store, without secrets, or a folder.
type Settings struct {
	Provider   string `json:"provider,omitempty"` // the preset it was entered with
	Backend    string `json:"backend,omitempty"`
	Bucket     string `json:"bucket,omitempty"`
	Prefix     string `json:"prefix,omitempty"`
	Region     string `json:"region,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	PathStyle  bool   `json:"path_style,omitempty"`
	SSE        string `json:"sse,omitempty"`
	KMSKeyID   string `json:"kms_key_id,omitempty"`
	AccountURL string `json:"account_url,omitempty"`
	CACert     string `json:"ca_cert,omitempty"` // PEM; public
	PartSizeMB int    `json:"part_size_mb,omitempty"`
	// Of a folder zone: the approved folder, and where the administrator says
	// that the drive is
	Folder   string `json:"folder,omitempty"`
	Location string `json:"location,omitempty"`
}

type secrets struct {
	AccessKeyID      string `json:"access_key_id,omitempty"`
	SecretAccessKey  string `json:"secret_access_key,omitempty"`
	GCSCredentials   string `json:"gcs_credentials,omitempty"`
	ConnectionString string `json:"connection_string,omitempty"`
}

func split(c storage.ObjectStoreCheck) (Settings, secrets) {
	return Settings{Backend: c.Backend, Bucket: c.Bucket, Prefix: strings.Trim(c.Prefix, "/"), Region: c.Region, Endpoint: c.Endpoint,
			PathStyle: c.ForcePathStyle, SSE: c.SSE, KMSKeyID: c.KMSKeyID, AccountURL: c.AccountURL, CACert: c.CACert, PartSizeMB: c.PartSizeMB},
		secrets{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, GCSCredentials: c.GCSCredentials, ConnectionString: c.ConnectionString}
}

func join(s Settings, k secrets) storage.ObjectStoreCheck {
	part := s.PartSizeMB
	if part == 0 {
		part, _ = strconv.Atoi(os.Getenv("BLOB_PART_SIZE_MB"))
	}
	return storage.ObjectStoreCheck{
		ObjectStoreConfig: storage.ObjectStoreConfig{Backend: s.Backend, Bucket: s.Bucket, Prefix: s.Prefix, Region: s.Region, Endpoint: s.Endpoint,
			ForcePathStyle: s.PathStyle, SSE: s.SSE, KMSKeyID: s.KMSKeyID, AccountURL: s.AccountURL, ConnectionString: k.ConnectionString, PartSizeMB: part},
		AccessKeyID: k.AccessKeyID, SecretAccessKey: k.SecretAccessKey, GCSCredentials: k.GCSCredentials, CACert: s.CACert,
	}
}

// Sealer encrypts zone keys and credentials in the database with the
// installation's master key. With a nil KMS there is no safe way to keep them.
type Sealer struct {
	KMS   encrypt.KMSClient
	KeyID string
}

const sealedPrefix = "kms1:"

func (s Sealer) seal(plain []byte) (string, error) {
	if s.KMS == nil {
		return "", refuse("Keys cannot be saved, because this server runs with the test key service (ENCRYPTION_MODE=mock) and could not protect them. Use the server's own identity, or set up a key service first.")
	}
	sealed, err := s.KMS.Encrypt(s.KeyID, plain)
	if err != nil {
		return "", fmt.Errorf("encrypt with the master key: %w", err)
	}
	return sealedPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func (s Sealer) open(stored string) ([]byte, error) {
	encoded, ok := strings.CutPrefix(stored, sealedPrefix)
	if !ok || s.KMS == nil {
		return nil, errors.New("it cannot be decrypted with this server's key service")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	plain, err := s.KMS.Decrypt(s.KeyID, raw)
	if err != nil {
		return nil, fmt.Errorf("decrypt with the master key: %w", err)
	}
	return plain, nil
}

func (s Sealer) sealSecrets(k secrets) (string, error) {
	if k == (secrets{}) {
		return "", nil
	}
	raw, err := json.Marshal(k)
	if err != nil {
		return "", err
	}
	return s.seal(raw)
}

func (s Sealer) openSecrets(stored string) (k secrets, err error) {
	if stored == "" {
		return k, nil
	}
	raw, err := s.open(stored)
	if err != nil {
		return k, fmt.Errorf("the storage credentials: %w", err)
	}
	return k, json.Unmarshal(raw, &k)
}

func (s Sealer) connection(z *record) (storage.ObjectStoreCheck, error) {
	k, err := s.openSecrets(z.secrets)
	return join(z.Settings, k), err
}

// ownerKey is a file in the bucket that says who uses it.
const ownerKey = "securestor-installation.json"

type owner struct {
	InstallationID string `json:"installation_id"`
	ZoneID         string `json:"zone_id,omitempty"`
}

// readOwner returns nil if the bucket has no owner.
func readOwner(ctx context.Context, store storage.ObjectStore) (*owner, error) {
	rc, err := store.Get(ctx, ownerKey, 0, -1)
	if errors.Is(err, storage.ErrObjectNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", ownerKey, err)
	}
	defer rc.Close()
	var o owner
	if err := json.NewDecoder(io.LimitReader(rc, 4<<10)).Decode(&o); err != nil {
		return &owner{InstallationID: "unknown"}, nil
	}
	return &o, nil
}

func (m *Manager) installation(ctx context.Context) (id string, err error) {
	err = m.DB.QueryRowContext(database.WithSystemScope(ctx), `SELECT installation_id FROM storage_installation`).Scan(&id)
	if err != nil {
		err = fmt.Errorf("read the installation's ID: %w", err)
	}
	return id, err
}

// take makes sure that nobody else uses the bucket and prefix, and marks it as
// used by the zone.
func (m *Manager) take(ctx context.Context, in storage.ObjectStoreCheck, zoneID uuid.UUID) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	us, err := m.installation(ctx)
	if err != nil {
		return err
	}
	store, err := in.Open(ctx)
	if err != nil {
		return err
	}
	cur, err := readOwner(ctx, store)
	if err != nil {
		return err
	}
	switch {
	case cur == nil:
		found := errors.New("found")
		for _, prefix := range []string{"blobs/", "files/"} {
			err := store.List(ctx, prefix, func(string, int64) error { return found })
			if errors.Is(err, found) {
				return refuse("There are SecureStor files in this bucket and prefix already. Choose an empty one.")
			}
			if err != nil {
				return fmt.Errorf("list the bucket: %w", err)
			}
		}
	case cur.InstallationID != us:
		return refuse("Another SecureStor installation uses this bucket and prefix. Choose another one.")
	case cur.ZoneID != "" && cur.ZoneID != zoneID.String():
		if id, err := uuid.Parse(cur.ZoneID); err == nil {
			if other, err := loadZone(ctx, m.DB, id); err == nil {
				return refuse("The zone %q uses this bucket and prefix already.", other.Name)
			} else if !errors.Is(err, ErrNoZone) {
				return err
			}
		}
	}
	raw, err := json.Marshal(owner{us, zoneID.String()})
	if err != nil {
		return err
	}
	return store.Put(ctx, ownerKey, strings.NewReader(string(raw)))
}

// taken checks that a changed connection still leads to the zone's bucket.
func (m *Manager) taken(ctx context.Context, in storage.ObjectStoreCheck, zoneID uuid.UUID) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	store, err := in.Open(ctx)
	if err != nil {
		return err
	}
	cur, err := readOwner(ctx, store)
	if err != nil {
		return err
	}
	if cur == nil || cur.ZoneID != zoneID.String() {
		return refuse("This is not the storage of this zone: its marker %s is missing or names another one.", ownerKey)
	}
	return nil
}

// The connection of the whole installation that an earlier build of the
// Storage page made (storage_connection). It stays in use as Default.

// SetInEnvironment reports whether the server's own settings decide about
// Default. "local" does, too.
func SetInEnvironment() bool { return strings.TrimSpace(os.Getenv("BLOB_BACKEND")) != "" }

func loadConnection(ctx context.Context, db execer) (settings Settings, sealed, state, by string, err error) {
	var raw []byte
	err = db.QueryRowContext(database.WithSystemScope(ctx), `SELECT settings, secrets, state, created_by FROM storage_connection`).Scan(&raw, &sealed, &state, &by)
	if err == nil {
		err = json.Unmarshal(raw, &settings)
	}
	return settings, sealed, state, by, err
}

// Active returns the connected store that is Default, or nil.
func Active(ctx context.Context, db *sql.DB, s Sealer) (*storage.ObjectStoreCheck, error) {
	if SetInEnvironment() {
		return nil, nil
	}
	settings, sealed, state, _, err := loadConnection(ctx, db)
	if errors.Is(err, sql.ErrNoRows) || err == nil && state != "switched" {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load the storage connection: %w", err)
	}
	k, err := s.openSecrets(sealed)
	if err != nil {
		return nil, err
	}
	out := join(settings, k)
	return &out, nil
}

// InUse reports whether Default is a store connected in the Storage page.
func InUse(ctx context.Context, db *sql.DB) (bool, error) {
	if SetInEnvironment() {
		return false, nil
	}
	_, _, state, _, err := loadConnection(ctx, db)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return state == "switched", err
}
