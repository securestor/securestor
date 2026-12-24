package repository

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

func makePlatformAdmin(t *testing.T, db *sql.DB, user uuid.UUID) {
	t.Helper()
	if _, err := db.Exec(`UPDATE users SET is_super_admin = true WHERE user_id = $1`, user); err != nil {
		t.Fatal(err)
	}
}

func TestPlatformTenants(t *testing.T) {
	db := complianceTestDB(t)
	a, b := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	seedArtifact(t, db, a, "pt-1", 100)
	seedArtifact(t, db, a, "pt-2", 50)
	if _, err := db.Exec(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test')`,
		a.tenant, "second-"+uuid.NewString()[:8]); err != nil {
		t.Fatal(err)
	}
	var name string
	if err := db.QueryRow(`SELECT name FROM tenants WHERE tenant_id = $1`, a.tenant).Scan(&name); err != nil {
		t.Fatal(err)
	}
	repo, ctx := NewPlatformRepository(db), database.WithSystemScope(context.Background())
	got, total, err := repo.Tenants(ctx, TenantQuery{Search: name, Limit: 10})
	if err != nil || total != 1 || len(got) != 1 {
		t.Fatalf("search: %+v total=%d err=%v", got, total, err)
	}
	// Two users and two artifacts must not multiply each other.
	if x := got[0]; x.Users != 2 || x.Artifacts != 2 || x.StorageBytes != 150 || x.Repositories != 1 || x.Status != "active" {
		t.Fatalf("usage: %+v", x)
	}
	if _, n, err := repo.Tenants(ctx, TenantQuery{Search: "%"}); err != nil || n != 0 {
		t.Fatalf("%% must be taken literally: %d err=%v", n, err)
	}
	names, err := repo.TenantNames(ctx, []string{a.tenant.String(), b.tenant.String(), uuid.NewString()})
	if err != nil || len(names) != 2 || names[a.tenant.String()] != name {
		t.Fatalf("names: %v err=%v", names, err)
	}
}

func TestPlatformAdministrators(t *testing.T) {
	db := complianceTestDB(t)
	a, b := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	makePlatformAdmin(t, db, a.user)
	repo, ctx := NewPlatformRepository(db), database.WithSystemScope(context.Background())
	byA := PlatformAction{ActorID: a.user, Reason: "on call this month", IP: "127.0.0.1", UserAgent: "go-test"}
	byB := PlatformAction{ActorID: b.user, Reason: "on call this month"}

	check := func(what string, got, want error) {
		t.Helper()
		if !errors.Is(got, want) {
			t.Fatalf("%s: %v, want %v", what, got, want)
		}
	}
	check("someone who is not an administrator", repo.SetAdministrator(ctx, b.user, true, byB), ErrAccessWithdrawn)
	check("unknown user", repo.SetAdministrator(ctx, uuid.New(), true, byA), ErrNotFound)
	check("own access", repo.SetAdministrator(ctx, a.user, false, byA), ErrOwnAccess)
	check("grant", repo.SetAdministrator(ctx, b.user, true, byA), nil)
	check("grant again", repo.SetAdministrator(ctx, b.user, true, byA), ErrNoChange)

	// Two administrators removing each other at once: one of them stays.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); errs[0] = repo.SetAdministrator(ctx, b.user, false, byA) }()
	go func() { defer wg.Done(); errs[1] = repo.SetAdministrator(ctx, a.user, false, byB) }()
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("exactly one removal must succeed: %v", errs)
	}

	if _, err := db.Exec(`UPDATE users SET is_super_admin = (user_id = $1), is_active = (user_id = $1) WHERE user_id IN ($1, $2)`, a.user, b.user); err != nil {
		t.Fatal(err)
	}
	check("inactive person", repo.SetAdministrator(ctx, b.user, true, byA), ErrNotEligible)

	// Changes made with the command line tool are listed too, with the account
	// they changed and no actor.
	if _, err := db.Exec(`INSERT INTO super_admin_actions (user_id, tenant_id, action_type, resource_type, resource_id, justification, result, created_at)
		VALUES ($1, $2, 'cli.grant_super_admin', 'user', $3, 'command line', 'success', now() + interval '1 second')`, a.user, a.tenant, a.user.String()); err != nil {
		t.Fatal(err)
	}
	if cli, _, err := repo.Activity(ctx, "administrators", 1, 0); err != nil || cli[0].Action != "cli.grant_super_admin" || cli[0].Actor != "" || !strings.HasSuffix(cli[0].Detail, ": command line") {
		t.Fatalf("command line change: %+v err=%v", cli, err)
	}

	// The record of what an administrator did outlives their account.
	entries, total, err := repo.Activity(ctx, "administrators", 200, 0)
	if err != nil || total < 2 || entries[0].Detail == "" || entries[0].Kind != "administrators" {
		t.Fatalf("activity: %+v err=%v", entries, err)
	}
	if _, err := db.Exec(`DELETE FROM users WHERE user_id = $1`, a.user); err != nil {
		t.Fatal(err)
	}
	if _, after, err := repo.Activity(ctx, "administrators", 1, 0); err != nil || after != total {
		t.Fatalf("deleting the account removed its records: %d of %d left, err=%v", after, total, err)
	}
}

func TestPlatformHeartbeat(t *testing.T) {
	db := complianceTestDB(t)
	repo := NewPlatformRepository(db)
	node := PlatformNode{ID: uuid.New(), Hostname: "test", Version: "1"}
	listed := func() bool {
		nodes, err := repo.Nodes(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range nodes {
			if n.ID == node.ID {
				return n.Alive
			}
		}
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := repo.Heartbeat(ctx, node); err != nil || !listed() {
		t.Fatalf("heartbeat: %v", err)
	}
	done := make(chan struct{})
	go func() { defer close(done); repo.RunHeartbeat(ctx, node, func(error) {}) }()
	cancel()
	<-done
	if listed() {
		t.Fatal("a stopped server is still listed")
	}
}
