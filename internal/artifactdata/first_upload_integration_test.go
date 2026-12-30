package artifactdata_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/artifactdata"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/registry"
	"github.com/securestor/securestor/internal/storage"
)

func keyTestDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	if u, err := url.Parse(raw); err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatal(`refusing to run: database name in TEST_DATABASE_URL must contain "test"`)
	}
	db, err := database.NewPostgresDB(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	return db
}

func newStore(t *testing.T, kms encrypt.KMSClient) *artifactdata.Store {
	t.Helper()
	blobs, err := storage.NewBlobStorage(storage.StorageConfig{BasePath: t.TempDir(), DataShards: 2, ParityShards: 1})
	if err != nil {
		t.Fatal(err)
	}
	return &artifactdata.Store{Blobs: blobs, Encrypt: true, Encryption: encrypt.NewEncryptionService(kms), KMSKeyID: "k"}
}

func newTenant(t *testing.T, db *sql.DB) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := db.Exec(`INSERT INTO tenants (tenant_id, name, slug, contact_email) VALUES ($1, $2, $2, 'first@example.test')`, id, "first-"+id.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, id) })
	return id
}

// The first files of a tenant can arrive at the same time, on several servers
// and as uploads or as pushes to a registry. All are stored, with one key.
func TestFirstUploadsAtTheSameTime(t *testing.T) {
	db := keyTestDB(t)
	ctx := context.Background()
	kms := encrypt.NewMockKMSClient()
	for range 5 {
		tenant := newTenant(t, db)
		start := make(chan struct{})
		var wg sync.WaitGroup
		services := make([]*encrypt.TMKService, 16)
		for i := range services {
			tmk := encrypt.NewTMKService(db, kms) // as on a server of its own
			services[i] = tmk
			store := newStore(t, kms)
			store.TMK = tmk
			sealer := &registry.EnvelopeSealer{Encryption: encrypt.NewEncryptionService(kms), TMK: tmk, KMSKeyID: "k"}
			wg.Go(func() {
				<-start
				if i%2 == 0 {
					if _, err := store.Write(ctx, tenant, uuid.New(), "first", strings.NewReader("data"), uuid.Nil); err != nil {
						t.Errorf("upload: %v", err)
					}
					return
				}
				r, err := sealer.SealStream(ctx, tenant, strings.NewReader("data"))
				if err == nil {
					_, err = io.Copy(io.Discard, r)
				}
				if err != nil {
					t.Errorf("push: %v", err)
				}
			})
		}
		close(start)
		wg.Wait()

		want, err := encrypt.NewTMKService(db, kms).GetActiveTMK(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range services {
			if got, err := s.GetActiveTMK(ctx, tenant); err != nil || !bytes.Equal(got, want) {
				t.Errorf("a server uses another key than the stored one (%v)", err)
			}
		}
	}
}

type brokenKMS struct{ encrypt.KMSClient }

var errKMSDown = errors.New("key service is down")

func (brokenKMS) Decrypt(string, []byte) ([]byte, error) { return nil, errKMSDown }

// A key that exists but cannot be read is not replaced, and the reason is reported.
func TestUnreadableKeyIsNotReplaced(t *testing.T) {
	db := keyTestDB(t)
	ctx := context.Background()
	kms := encrypt.NewMockKMSClient()
	tenant := newTenant(t, db)
	store := newStore(t, kms)
	store.TMK = encrypt.NewTMKService(db, kms)
	upload := func() error {
		_, err := store.Write(ctx, tenant, uuid.New(), "f", strings.NewReader("data"), uuid.Nil)
		return err
	}
	if err := upload(); err != nil {
		t.Fatal(err)
	}
	store.TMK = encrypt.NewTMKService(db, brokenKMS{kms})
	if err := upload(); !errors.Is(err, errKMSDown) {
		t.Errorf("want the key service's error, got %v", err)
	}
	if _, err := db.Exec(`UPDATE tenant_master_keys SET is_active = false WHERE tenant_id = $1`, tenant); err != nil {
		t.Fatal(err)
	}
	store.TMK = encrypt.NewTMKService(db, kms)
	if err := upload(); err == nil || !strings.Contains(err.Error(), "no active TMK") {
		t.Errorf("a key that was turned off must stay off, got %v", err)
	}
}
