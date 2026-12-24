package virtualrepo

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
)

func TestIsVirtualAndRemoteKind(t *testing.T) {
	if !IsVirtual(&models.Repository{RepositoryType: "Virtual"}) || IsVirtual(&models.Repository{RepositoryType: "local"}) || IsVirtual(nil) {
		t.Fatal("IsVirtual")
	}
	if !IsRemoteKind(&models.Repository{RemoteURL: "https://x"}) || IsRemoteKind(&models.Repository{RepositoryType: "local"}) {
		t.Fatal("IsRemoteKind")
	}
}

// These tests need a disposable PostgreSQL database; its name must contain "test":
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_test?sslmode=disable go test ./internal/virtualrepo/
var migrateOnce sync.Once

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatalf("refusing to run: database name in TEST_DATABASE_URL must contain \"test\"")
	}
	db, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var merr error
	migrateOnce.Do(func() { merr = database.RunMigrations(db) })
	if merr != nil {
		t.Fatalf("migrations: %v", merr)
	}
	return db
}

func TestSetMembers(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	var tenant, otherTenant uuid.UUID
	slug := "virt-" + uuid.NewString()[:8]
	for _, tt := range []*uuid.UUID{&tenant, &otherTenant} {
		if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug+uuid.NewString()[:4]).Scan(tt); err != nil {
			t.Fatal(err)
		}
		id := *tt
		t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, id) })
	}
	repo := func(tenantID uuid.UUID, name, typ, rt, url string) uuid.UUID {
		var id uuid.UUID
		if err := db.QueryRow(`INSERT INTO repositories (tenant_id, name, type, remote_url, settings)
			VALUES ($1, $2, $3, NULLIF($5, ''), jsonb_build_object('repository_type', $4::text)) RETURNING repository_id`,
			tenantID, name, typ, rt, url).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	virtual := repo(tenant, "npm-all", "npm", "virtual", "")
	hosted := repo(tenant, "npm-local", "npm", "local", "")
	hosted2 := repo(tenant, "npm-team", "npm", "local", "")
	remote := repo(tenant, "npm-remote", "npm", "remote", "https://registry.npmjs.org")
	pypi := repo(tenant, "py-local", "pypi", "local", "")
	otherVirtual := repo(tenant, "npm-all-2", "npm", "virtual", "")
	foreign := repo(otherTenant, "npm-foreign", "npm", "local", "")

	st := NewStore(db)
	ctx = database.WithTenantScope(ctx, tenant)
	if err := st.SetMembers(ctx, tenant, virtual, []uuid.UUID{hosted2, hosted, remote}, &hosted); err != nil {
		t.Fatal(err)
	}
	members, deploy, err := st.Members(ctx, tenant, virtual)
	if err != nil || len(members) != 3 || members[0].ID != hosted2 || members[2].ID != remote || deploy == nil || deploy.ID != hosted {
		t.Fatalf("members %+v deploy %+v err %v", members, deploy, err)
	}
	if !IsRemoteKind(&members[2]) {
		t.Fatalf("remote member kind: %+v", members[2])
	}
	list, deployID, err := st.List(ctx, tenant, virtual)
	if err != nil || len(list) != 3 || list[1].Position != 1 || deployID == nil || *deployID != hosted {
		t.Fatalf("list %+v %v %v", list, deployID, err)
	}
	if names, _ := st.VirtualsContaining(ctx, tenant, hosted); len(names) != 1 || names[0] != "npm-all" {
		t.Fatalf("virtuals containing: %v", names)
	}

	for name, tc := range map[string]struct {
		target  uuid.UUID
		members []uuid.UUID
		deploy  *uuid.UUID
		want    error
	}{
		"other package type":    {virtual, []uuid.UUID{pypi}, nil, ErrInvalid},
		"nested virtual":        {virtual, []uuid.UUID{otherVirtual}, nil, ErrInvalid},
		"other tenant":          {virtual, []uuid.UUID{foreign}, nil, ErrInvalid},
		"self":                  {virtual, []uuid.UUID{virtual}, nil, ErrInvalid},
		"duplicate":             {virtual, []uuid.UUID{hosted, hosted}, nil, ErrInvalid},
		"deploy not a member":   {virtual, []uuid.UUID{hosted}, &hosted2, ErrInvalid},
		"remote deploy":         {virtual, []uuid.UUID{remote}, &remote, ErrInvalid},
		"target is not virtual": {hosted, []uuid.UUID{hosted2}, nil, ErrNotVirtual},
		"target does not exist": {uuid.New(), nil, nil, ErrNotFound},
	} {
		if err := st.SetMembers(ctx, tenant, tc.target, tc.members, tc.deploy); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	// Failed updates change nothing
	if members, _, _ := st.Members(ctx, tenant, virtual); len(members) != 3 {
		t.Fatalf("members changed by a failed update: %d", len(members))
	}
	// Clearing
	if err := st.SetMembers(ctx, tenant, virtual, nil, nil); err != nil {
		t.Fatal(err)
	}
	if members, deploy, _ := st.Members(ctx, tenant, virtual); len(members) != 0 || deploy != nil {
		t.Fatal("clear failed")
	}
}
