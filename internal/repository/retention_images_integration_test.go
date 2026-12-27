package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// A multi-platform image is kept or deleted as a whole.
func TestRetentionKeepsThePlatformsOfAnImageIntegration(t *testing.T) {
	db := complianceTestDB(t)
	ctx := context.Background()
	f := seedComplianceTenant(t, db)
	rules := NewRetentionRuleRepository(db)
	now := time.Now()
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	ids := map[string]uuid.UUID{}
	push := func(version, checksum string, age time.Duration, children ...string) {
		t.Helper()
		meta := map[string]interface{}{"manifest_digest": checksum, "storage_id": "docker-manifest-" + checksum, "layer_digests": []string{}}
		if len(children) > 0 {
			meta["child_digests"] = children
		}
		raw, _ := json.Marshal(meta)
		var id uuid.UUID
		if err := db.QueryRow(`
			INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by, metadata, created_at)
			VALUES ($1, $2, 'app', $3, 'docker', 1, $4, $5, $6, $7) RETURNING artifact_id`,
			f.tenant, f.repo, version, checksum, f.user, raw, now.Add(-age)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[version] = id
	}
	const day = 24 * time.Hour
	// Platform images are pushed just before their tag
	push(digest("a"), digest("a"), 40*day+time.Minute)
	push("1.0", digest("1"), 40*day, digest("a"), digest("b"))
	push(digest("b"), digest("b"), 40*day+time.Minute)
	push(digest("c"), digest("c"), 10*day+time.Minute)
	push("2.0", digest("2"), 10*day, digest("c"))
	push("2.0-arm64", digest("d"), 10*day+time.Minute) // a platform with a tag of its own
	push("3.0", digest("3"), 5*day, digest("d"))
	push(digest("e"), digest("e"), 3*day)     // left behind by a tag that moved
	push(digest("f"), digest("f"), time.Hour) // its tag may still be on the way

	matched := func(age, keep int) []string {
		t.Helper()
		r := RetentionRule{RepositoryID: &f.repo}
		if age > 0 {
			r.MaxAgeDays = &age
		}
		if keep > 0 {
			r.KeepLatest = &keep
		}
		cands, err := rules.Candidates(ctx, f.tenant, r, now)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, c := range cands {
			out = append(out, c.Version)
		}
		sort.Strings(out)
		return out
	}
	for _, tc := range []struct {
		age, keep int
		want      []string
	}{
		{0, 1, []string{"1.0", "2.0", digest("e")}},
		{0, 2, []string{"1.0", digest("e")}},
		{0, 3, []string{digest("e")}}, // all three tags stay
		{30, 0, []string{"1.0"}},
		{1, 0, []string{"1.0", "2.0", "3.0", digest("e")}},
	} {
		if got := matched(tc.age, tc.keep); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("age %d, keep %d: %v, want %v", tc.age, tc.keep, got, tc.want)
		}
	}

	del := func(version string) error {
		_, err := rules.DeleteCandidate(ctx, f.tenant, Candidate{ArtifactID: ids[version], RepositoryID: f.repo})
		return err
	}
	// Matched before a tag referred to it: it stays
	if err := del(digest("a")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a platform in use: %v, want ErrNotFound", err)
	}
	// Once the tag is gone, its platforms follow
	if err := del("1.0"); err != nil {
		t.Fatal(err)
	}
	if got, want := matched(30, 0), []string{digest("a"), digest("b")}; !reflect.DeepEqual(got, want) {
		t.Errorf("after the tag: %v, want %v", got, want)
	}
	for _, v := range []string{"a", "b"} {
		if err := del(digest(v)); err != nil {
			t.Errorf("platform %s without a tag: %v", v, fmt.Sprint(err))
		}
	}
}

// Scope says at which step a rule loses its versions.
func TestRetentionScopeExplainsARuleIntegration(t *testing.T) {
	db := complianceTestDB(t)
	ctx := context.Background()
	f, other := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	seedArtifact(t, db, other, "not-ours", 1)
	now := time.Now()
	add := func(name, version string, age time.Duration) {
		t.Helper()
		if _, err := db.Exec(`
			INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by, created_at)
			VALUES ($1, $2, $3, $4, 'firmware', 1, 'sha256:x', $5, $6)`, f.tenant, f.repo, name, version, f.user, now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	const day = 24 * time.Hour
	add("nightly", "1", 40*day)
	add("nightly", "2", 10*day)
	add("nightly", "3", day)
	add("tool", "1", 5*day)
	number := func(n int) *int { return &n }

	for name, tc := range map[string]struct {
		rule                                      RetentionRule
		repo, ofType, named, oldEnough, notNewest int
	}{
		"everything":    {RetentionRule{}, 4, 4, 4, 4, 4},
		"another type":  {RetentionRule{ArtifactTypes: []string{"generic"}}, 4, 0, 0, 0, 0},
		"unknown name":  {RetentionRule{NamePattern: "retention-test"}, 4, 4, 0, 0, 0},
		"pattern":       {RetentionRule{NamePattern: "night*"}, 4, 4, 3, 3, 3},
		"age":           {RetentionRule{NamePattern: "nightly", MaxAgeDays: number(30)}, 4, 4, 3, 1, 3},
		"newest":        {RetentionRule{KeepLatest: number(1)}, 4, 4, 4, 4, 2},
		"age and count": {RetentionRule{MaxAgeDays: number(90), KeepLatest: number(1)}, 4, 4, 4, 0, 2},
	} {
		t.Run(name, func(t *testing.T) {
			tc.rule.RepositoryID = &f.repo
			got, err := NewRetentionRuleRepository(db).Scope(ctx, f.tenant, tc.rule, now)
			if err != nil {
				t.Fatal(err)
			}
			if got.InRepository != tc.repo || got.OfType != tc.ofType || got.Named != tc.named || got.OldEnough != tc.oldEnough || got.BeyondNewest != tc.notNewest {
				t.Errorf("%+v", got)
			}
			if !reflect.DeepEqual(got.Types, []string{"firmware"}) {
				t.Errorf("types %v", got.Types)
			}
			if tc.ofType > 0 && !reflect.DeepEqual(got.Names, []NameCount{{"nightly", 3}, {"tool", 1}}) {
				t.Errorf("names %v", got.Names)
			}
			if (got.OldestAt != nil) != (tc.named > 0) {
				t.Errorf("oldest %v", got.OldestAt)
			}
		})
	}
	// Nothing at all, and nothing of another tenant
	empty := uuid.New()
	got, err := NewRetentionRuleRepository(db).Scope(ctx, f.tenant, RetentionRule{RepositoryID: &empty}, now)
	if err != nil || got.InRepository != 0 || len(got.Types) != 0 || len(got.Names) != 0 || got.OldestAt != nil {
		t.Errorf("empty repository: %+v, %v", got, err)
	}
	if all, err := NewRetentionRuleRepository(db).Scope(ctx, f.tenant, RetentionRule{}, now); err != nil || all.InRepository != 4 {
		t.Errorf("every repository: %+v, %v", all, err)
	}
}
