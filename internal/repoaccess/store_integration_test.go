package repoaccess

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
)

// These tests need a disposable PostgreSQL database; its name must contain "test":
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_test?sslmode=disable go test ./internal/repoaccess/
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

type seeded struct {
	tenant, alice, bob, carol, group, repo, other, artifact uuid.UUID
}

func seed(t *testing.T, db *sql.DB) seeded {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var s seeded
	slug := "perm-" + uuid.NewString()[:8]
	must(db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&s.tenant))
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, s.tenant) })
	for _, u := range []struct {
		name string
		id   *uuid.UUID
	}{{"alice", &s.alice}, {"bob", &s.bob}, {"carol", &s.carol}} {
		must(db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`,
			s.tenant, slug+"-"+u.name).Scan(u.id))
	}
	must(db.QueryRow(`INSERT INTO user_groups (tenant_id, display_name) VALUES ($1, 'platform') RETURNING group_id`, s.tenant).Scan(&s.group))
	_, err := db.Exec(`INSERT INTO user_group_members (group_id, user_id, tenant_id) VALUES ($1, $2, $3)`, s.group, s.carol, s.tenant)
	must(err)
	must(db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`,
		s.tenant, slug+"-secret").Scan(&s.repo))
	must(db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`,
		s.tenant, slug+"-open").Scan(&s.other))
	must(db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
		VALUES ($1, $2, 'a', '1', 'generic', 1, 'sha256:x', $3) RETURNING artifact_id`, s.tenant, s.repo, s.alice).Scan(&s.artifact))
	return s
}

func TestStoreGrantsAndEffectiveAccess(t *testing.T) {
	db := testDB(t)
	s := seed(t, db)
	st := NewStore(db)
	ctx := database.WithTenantScope(context.Background(), s.tenant)

	// No grants: unrestricted
	e, err := st.Effective(ctx, s.tenant, s.repo, s.bob)
	if err != nil || e.Restricted {
		t.Fatalf("unrestricted: %+v %v", e, err)
	}

	err = st.Replace(ctx, s.tenant, s.repo, s.alice, []GrantInput{
		{SubjectType: "user", SubjectID: s.alice, Level: "manage"},
		{SubjectType: "group", SubjectID: s.group, Level: "read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		user uuid.UUID
		want Level
	}{{s.alice, Manage}, {s.carol, Read}, {s.bob, None}} {
		e, err := st.Effective(ctx, s.tenant, s.repo, tc.user)
		if err != nil || !e.Restricted || e.Granted != tc.want {
			t.Errorf("effective for %s: %+v %v, want %v", tc.user, e, err, tc.want)
		}
	}
	hidden, err := st.HiddenRepositories(ctx, Caller{UserID: s.bob, TenantID: s.tenant})
	if err != nil || !hidden[s.repo] || hidden[s.other] {
		t.Fatalf("hidden for bob: %v %v", hidden, err)
	}
	hidden, _ = st.HiddenRepositories(ctx, Caller{UserID: s.carol, TenantID: s.tenant})
	if hidden[s.repo] {
		t.Fatal("group member should see the repository")
	}

	grants, err := st.List(ctx, s.tenant, s.repo)
	if err != nil || len(grants) != 2 || grants[0].SubjectName != "platform" || grants[1].Level != "manage" {
		t.Fatalf("list: %+v %v", grants, err)
	}
	if repo, ok, err := st.RepositoryOfArtifact(ctx, s.tenant, s.artifact); err != nil || !ok || repo != s.repo {
		t.Fatalf("artifact repository: %v %v %v", repo, ok, err)
	}

	// Validation: unknown subject, other tenant's user, duplicates, bad level
	for _, bad := range [][]GrantInput{
		{{SubjectType: "user", SubjectID: uuid.New(), Level: "read"}},
		{{SubjectType: "team", SubjectID: s.bob, Level: "read"}},
		{{SubjectType: "user", SubjectID: s.bob, Level: "owner"}},
		{{SubjectType: "user", SubjectID: s.bob, Level: "read"}, {SubjectType: "user", SubjectID: s.bob, Level: "write"}},
	} {
		if err := st.Replace(ctx, s.tenant, s.repo, s.alice, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("Replace(%+v) = %v, want ErrInvalid", bad, err)
		}
	}
	// A failed replace changes nothing
	if grants, _ := st.List(ctx, s.tenant, s.repo); len(grants) != 2 {
		t.Fatalf("grants changed by a failed replace: %+v", grants)
	}

	if ok, err := st.Delete(ctx, s.tenant, s.repo, grants[0].ID); err != nil || !ok {
		t.Fatalf("delete: %v %v", ok, err)
	}
	// Removing the last grant makes the repository unrestricted again
	if err := st.Replace(ctx, s.tenant, s.repo, s.alice, nil); err != nil {
		t.Fatal(err)
	}
	if e, _ := st.Effective(ctx, s.tenant, s.repo, s.bob); e.Restricted {
		t.Fatal("empty grant list should lift the restriction")
	}

	groups, err := st.Groups(ctx, s.tenant)
	if err != nil || len(groups) != 1 || groups[0].MemberCount != 1 {
		t.Fatalf("groups: %+v %v", groups, err)
	}
}

func TestStoreLocalGroups(t *testing.T) {
	db := testDB(t)
	s := seed(t, db)
	st := NewStore(db)
	ctx := database.WithTenantScope(context.Background(), s.tenant)

	g, err := st.CreateGroup(ctx, s.tenant, " release-managers ", []uuid.UUID{s.bob, s.bob})
	if err != nil || g.Source != "local" || g.MemberCount != 1 || g.DisplayName != "release-managers" {
		t.Fatalf("CreateGroup = %+v, %v", g, err)
	}
	if _, err := st.CreateGroup(ctx, s.tenant, "release-managers", nil); !errors.Is(err, ErrGroupName) {
		t.Fatalf("duplicate name: %v", err)
	}
	if _, err := st.CreateGroup(ctx, s.tenant, "strangers", []uuid.UUID{uuid.New()}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a user from nowhere: %v", err)
	}

	// Access through the group follows membership on the next check.
	if err := st.Replace(ctx, s.tenant, s.repo, s.alice, []GrantInput{
		{SubjectType: "user", SubjectID: s.alice, Level: "manage"},
		{SubjectType: "group", SubjectID: g.ID, Level: "write"},
	}); err != nil {
		t.Fatal(err)
	}
	if e, _ := st.Effective(ctx, s.tenant, s.repo, s.bob); e.Granted != Write {
		t.Fatalf("bob through the group: %+v", e)
	}
	if n, err := st.SetGroupMembers(ctx, s.tenant, g.ID, []uuid.UUID{s.carol}); err != nil || n != 1 {
		t.Fatalf("SetGroupMembers = %d, %v", n, err)
	}
	if e, _ := st.Effective(ctx, s.tenant, s.repo, s.bob); e.Granted != None {
		t.Fatalf("bob after leaving the group: %+v", e)
	}
	members, err := st.GroupMembers(ctx, s.tenant, g.ID)
	if err != nil || len(members) != 1 || members[0].UserID != s.carol {
		t.Fatalf("GroupMembers = %+v, %v", members, err)
	}

	if err := st.RenameGroup(ctx, s.tenant, g.ID, "releases"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteGroup(ctx, s.tenant, g.ID); err != nil {
		t.Fatal(err)
	}
	grants, _ := st.List(ctx, s.tenant, s.repo)
	for _, gr := range grants {
		if gr.SubjectID == g.ID {
			t.Fatal("deleting a group must remove its repository grants")
		}
	}
	if err := st.DeleteGroup(ctx, s.tenant, g.ID); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("second delete: %v", err)
	}

	// The seeded group came from SCIM (the column default): read-only here.
	for name, err := range map[string]error{
		"rename":  st.RenameGroup(ctx, s.tenant, s.group, "x"),
		"members": func() error { _, err := st.SetGroupMembers(ctx, s.tenant, s.group, nil); return err }(),
		"delete":  st.DeleteGroup(ctx, s.tenant, s.group),
	} {
		if !errors.Is(err, ErrGroupManaged) {
			t.Errorf("%s on a SCIM group: %v", name, err)
		}
	}
	// Another tenant cannot see or change the group.
	if _, err := st.GroupMembers(ctx, uuid.New(), s.group); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("cross-tenant members: %v", err)
	}
}

func TestGroupSettingsAndSSOSync(t *testing.T) {
	db := testDB(t)
	s := seed(t, db)
	st := NewStore(db)
	ctx := database.WithTenantScope(context.Background(), s.tenant)

	sync := func(user uuid.UUID, claims []string, incomplete bool) SSOSyncResult {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := SyncSSOGroups(ctx, tx, s.tenant, user, claims, incomplete)
		if err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return res
	}
	groupsOf := func(user uuid.UUID) map[string]bool {
		rows, err := db.Query(`SELECT g.display_name FROM user_group_members m JOIN user_groups g ON g.group_id = m.group_id WHERE m.user_id = $1`, user)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]bool{}
		for rows.Next() {
			var n string
			_ = rows.Scan(&n)
			out[n] = true
		}
		return out
	}

	// Off by default
	if res := sync(s.bob, []string{"eng"}, false); res.Skipped != "disabled" {
		t.Fatalf("default: %+v", res)
	}
	if _, err := st.SetGroupSettings(ctx, s.tenant, s.alice, LocalGroupsAuto, true); err != nil {
		t.Fatal(err)
	}

	local, err := st.CreateGroup(ctx, s.tenant, "Release", []uuid.UUID{s.alice})
	if err != nil {
		t.Fatal(err)
	}
	res := sync(s.bob, []string{"eng", "release", "eng"}, false)
	if res.Created != 1 || len(res.TakenOver) != 1 || res.Joined != 2 {
		t.Fatalf("first sync: %+v", res)
	}
	if g := groupsOf(s.bob); !g["eng"] || !g["Release"] {
		t.Fatalf("bob's groups: %v", g)
	}
	if g := groupsOf(s.alice); !g["Release"] {
		t.Fatal("a takeover keeps the group's other members until they sign in")
	}
	if _, err := st.SetGroupMembers(ctx, s.tenant, local.ID, nil); !errors.Is(err, ErrGroupSynced) {
		t.Fatalf("members of a synced group: %v", err)
	}
	if err := st.RenameGroup(ctx, s.tenant, local.ID, "Release managers"); err != nil {
		t.Fatalf("renaming a synced group: %v", err)
	}

	// The claim no longer lists eng: bob leaves it. An incomplete claim removes nothing.
	if res := sync(s.bob, []string{"release"}, true); res.Left != 0 {
		t.Fatalf("incomplete claim removed memberships: %+v", res)
	}
	if res := sync(s.bob, []string{"release"}, false); res.Left != 1 {
		t.Fatalf("second sync: %+v", res)
	}
	if g := groupsOf(s.bob); g["eng"] || !g["Release managers"] {
		t.Fatalf("bob after leaving eng: %v", g)
	}
	// The seeded SCIM group's name is left alone
	if res := sync(s.carol, []string{"platform"}, false); len(res.Conflicts) != 1 {
		t.Fatalf("claim naming a SCIM group: %+v", res)
	}

	// Connecting SCIM makes the identity provider the only source of groups.
	if _, err := db.Exec(`INSERT INTO scim_tokens (tenant_id, name, token_hash) VALUES ($1, 'okta', $2)`, s.tenant, []byte(uuid.NewString())); err != nil {
		t.Fatal(err)
	}
	gs, err := st.GroupSettings(ctx, s.tenant)
	if err != nil || !gs.SCIMConnected || gs.LocalGroupsAllowed || gs.SSOGroupSyncActive {
		t.Fatalf("with SCIM: %+v %v", gs, err)
	}
	if _, err := st.CreateGroup(ctx, s.tenant, "late", nil); !errors.Is(err, ErrLocalGroupsOff) {
		t.Fatalf("create with SCIM connected: %v", err)
	}
	if res := sync(s.bob, nil, false); res.Skipped != "scim" {
		t.Fatalf("sync with SCIM connected: %+v", res)
	}
	if _, err := st.SetGroupSettings(ctx, s.tenant, s.alice, LocalGroupsAllow, true); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateGroup(ctx, s.tenant, "late", nil); err != nil {
		t.Fatalf("mixed mode: %v", err)
	}
	if _, err := st.SetGroupSettings(ctx, s.tenant, s.alice, "sometimes", true); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad mode: %v", err)
	}
}
