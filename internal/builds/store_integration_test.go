package builds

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

func TestBuildLifecycle(t *testing.T) {
	db := testDB(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var tenant, dev, ciUser, policy, exchange, repo, ciArtifact, devArtifact uuid.UUID
	slug := "builds-" + uuid.NewString()[:8]
	must(db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&tenant))
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	must(db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`, tenant, slug+"-dev").Scan(&dev))
	must(db.QueryRow(`INSERT INTO users (tenant_id, username, email, is_service_account) VALUES ($1, $2::text, $2::text || '@service.invalid', true) RETURNING user_id`,
		tenant, slug+"-ci").Scan(&ciUser))
	must(db.QueryRow(`INSERT INTO ci_trust_policies (tenant_id, name, provider, issuer, audience, claim_rules, service_user_id)
		VALUES ($1, 'fw', 'github', 'https://token.actions.githubusercontent.com', 'securestor', '{"repository":"epos/fw"}', $2)
		RETURNING policy_id`, tenant, ciUser).Scan(&policy))
	must(db.QueryRow(`INSERT INTO ci_token_exchanges (tenant_id, policy_id, issuer, subject, claims, token_expires_at)
		VALUES ($1, $2, 'https://token.actions.githubusercontent.com', 'repo:epos/fw:ref:refs/heads/main', '{}', now() + interval '15 minutes')
		RETURNING exchange_id`, tenant, policy).Scan(&exchange))
	must(db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, tenant, slug).Scan(&repo))
	for _, a := range []struct {
		id *uuid.UUID
		by uuid.UUID
	}{{&ciArtifact, ciUser}, {&devArtifact, dev}} {
		must(db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
			VALUES ($1, $2, $3, '1', 'generic', 1, 'sha256:x', $4) RETURNING artifact_id`, tenant, repo, uuid.NewString()[:8], a.by).Scan(a.id))
	}

	ctx := database.WithTenantScope(context.Background(), tenant)
	st := NewStore(db)
	ci := Actor{UserID: ciUser, CI: &CI{PolicyID: policy, ExchangeID: exchange, Issuer: "https://token.actions.githubusercontent.com",
		Subject: "repo:epos/fw:ref:refs/heads/main", Commit: "abc1234", Ref: "refs/heads/main", RunURL: "https://github.com/epos/fw/actions/runs/1"}}

	// The CI's claims win over what the request says.
	b, created, err := st.Start(ctx, tenant, ci, StartInput{Name: "fw-nightly", Number: "1", Commit: "fffffff", Ref: "refs/heads/evil"})
	if err != nil || !created || !b.CIVerified || b.Commit != "abc1234" || b.Ref != "refs/heads/main" || b.TrustPolicy != "fw" {
		t.Fatalf("start: %+v %v", b, err)
	}
	// A retried CI step gets the same build; someone else gets a conflict.
	if again, created, err := st.Start(ctx, tenant, ci, StartInput{Name: "fw-nightly", Number: "1"}); err != nil || created || again.ID != b.ID {
		t.Fatalf("retry: %v %v", created, err)
	}
	if _, _, err := st.Start(ctx, tenant, Actor{UserID: dev}, StartInput{Name: "fw-nightly", Number: "1"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("someone else's build number: %v", err)
	}

	// Only artifacts the CI uploaded join a verified build.
	if _, err := st.Link(ctx, tenant, b.ID, ci, []uuid.UUID{devArtifact}, nil); !errors.Is(err, ErrForbidden) {
		t.Fatalf("linking a developer's upload: %v", err)
	}
	if n, err := st.Link(ctx, tenant, b.ID, ci, []uuid.UUID{ciArtifact, ciArtifact}, nil); err != nil || n != 1 {
		t.Fatalf("link: %d %v", n, err)
	}
	if _, err := st.Link(ctx, tenant, b.ID, ci, []uuid.UUID{uuid.New()}, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown artifact: %v", err)
	}

	// Developers and admins cannot declare it passed.
	if _, err := st.Finish(ctx, tenant, b.ID, Actor{UserID: dev, Admin: true}, FinishInput{Status: StatusPassed}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("admin finishing a verified build: %v", err)
	}
	done, err := st.Finish(ctx, tenant, b.ID, ci, FinishInput{Status: StatusPassed, Tests: &Tests{Passed: 120, Skipped: 3}})
	if err != nil || done.Status != StatusPassed || done.FinishedAt == nil || done.Tests.Passed != 120 {
		t.Fatalf("finish: %+v %v", done, err)
	}
	if _, err := st.Finish(ctx, tenant, b.ID, ci, FinishInput{Status: StatusPassed}); err != nil {
		t.Fatalf("repeating the same status: %v", err)
	}
	if _, err := st.Finish(ctx, tenant, b.ID, ci, FinishInput{Status: StatusFailed}); !errors.Is(err, ErrConflict) {
		t.Fatalf("changing a finished build: %v", err)
	}
	if _, err := st.Link(ctx, tenant, b.ID, ci, []uuid.UUID{ciArtifact}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("linking after the build finished: %v", err)
	}

	// An unverified build of the same artifact does not outrank the verified pass.
	m, _, err := st.Start(ctx, tenant, Actor{UserID: dev}, StartInput{Name: "fw-manual", Number: "1"})
	must(err)
	if _, err := st.Link(ctx, tenant, m.ID, Actor{UserID: dev}, []uuid.UUID{ciArtifact}, nil); err != nil {
		t.Fatalf("manual link: %v", err)
	}
	found, err := st.ForArtifact(ctx, tenant, ciArtifact, 10)
	if err != nil || len(found) != 2 || found[0].ID != b.ID {
		t.Fatalf("for artifact: %+v %v", found, err)
	}

	d, err := st.Detail(ctx, tenant, b.ID, map[uuid.UUID]bool{repo: true})
	if err != nil || len(d.Artifacts) != 0 || d.HiddenArtifacts != 1 {
		t.Fatalf("hidden repository: %+v %v", d, err)
	}
	list, total, err := st.List(ctx, tenant, Filter{Status: StatusPassed})
	if err != nil || total != 1 || list[0].ID != b.ID || list[0].ArtifactCount != 1 {
		t.Fatalf("list: %+v %d %v", list, total, err)
	}
}
