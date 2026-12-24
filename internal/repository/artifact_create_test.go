package repository

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/securestor/securestor/internal/models"
)

func TestCreateNewIsInsertOnlyAndUpsertStillUpdates(t *testing.T) {
	db := complianceTestDB(t)
	f, other := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	repo := NewArtifactRepository(db)
	art := func(n int) *models.Artifact {
		return &models.Artifact{Name: "lib", Version: "1.0.0", Type: "generic", RepositoryID: f.repo, TenantID: f.tenant,
			Size: int64(n), Checksum: fmt.Sprintf("sha256:%d", n), Metadata: map[string]interface{}{"n": n}}
	}
	const n = 16
	errs, arts := make([]error, n), make([]*models.Artifact, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() { defer wg.Done(); arts[i] = art(i + 1); errs[i] = repo.CreateNew(arts[i]) }()
	}
	wg.Wait()
	var winner *models.Artifact
	for i, err := range errs {
		if err == nil {
			if winner != nil {
				t.Fatal("two creates succeeded")
			}
			winner = arts[i]
		} else if !errors.Is(err, ErrArtifactExists) {
			t.Errorf("create %d: %v", i, err)
		}
	}
	if winner == nil {
		t.Fatal("no create succeeded")
	}
	got, err := repo.GetByNameVersionRepo("lib", "1.0.0", f.repo)
	if err != nil || got == nil || got.Checksum != winner.Checksum {
		t.Fatalf("stored %+v err %v, want %s", got, err, winner.Checksum)
	}

	foreign := art(1)
	foreign.TenantID = other.tenant
	foreign.Version = "9"
	if err := repo.CreateNew(foreign); !errors.Is(err, ErrRepositoryNotFound) {
		t.Errorf("another tenant's repository: %v", err)
	}

	// Metadata updates (npm dist-tags, NuGet unlist) of an unencrypted artifact
	got.Metadata["listed"] = false
	if err := repo.Update(got); err != nil {
		t.Fatalf("metadata update: %v", err)
	}
	// Concurrent upserts (mutable types) all succeed and leave one row
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a := art(100 + i)
			a.Version = "2.0.0"
			errs[i] = repo.Create(a)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("upsert %d: %v", i, err)
		}
	}
	var rows int
	if err := db.QueryRow(`SELECT count(*) FROM artifacts WHERE repository_id = $1 AND version = '2.0.0'`, f.repo).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("%d rows, err %v", rows, err)
	}
}

func TestCreateHandlesNULAndFailedTags(t *testing.T) {
	db := complianceTestDB(t)
	f := seedComplianceTenant(t, db)
	repo := NewArtifactRepository(db)
	a := &models.Artifact{Name: "lib", Version: "1", Type: "generic", RepositoryID: f.repo, TenantID: f.tenant, Checksum: "x",
		Metadata: map[string]interface{}{"d": "a\x00b", "literal": `c:\u0000`, "slash": `\`}}
	if err := repo.CreateNew(a); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetByNameVersionRepo("lib", "1", f.repo)
	if err != nil || got.Metadata["d"] != "ab" || got.Metadata["literal"] != `c:\u0000` || got.Metadata["slash"] != `\` {
		t.Fatalf("metadata %v err %v", got, err)
	}
	b := &models.Artifact{Name: "lib", Version: "2", Type: "generic", RepositoryID: f.repo, TenantID: f.tenant, Checksum: "x",
		Tags: []string{"fine", strings.Repeat("t", 101)}}
	if err := repo.CreateNew(b); err == nil {
		t.Fatal("a 101-character tag was stored")
	}
	if got, err := repo.GetByNameVersionRepo("lib", "2", f.repo); err != nil || got != nil {
		t.Fatalf("a failed create left %+v (err %v)", got, err)
	}
}
