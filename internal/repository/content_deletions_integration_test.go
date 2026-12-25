package repository

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

// Pushes postpone the removal of the layers they share with images that are
// deleted at the same time. Each locks several entries, so all must do it in
// the same order: otherwise two wait for each other and the database ends one.
func TestHoldAndQueueDoNotDeadlock(t *testing.T) {
	db := complianceTestDB(t)
	f := seedComplianceTenant(t, db)
	ctx := database.WithTenantScope(context.Background(), f.tenant)
	queue := NewContentDeletionRepository(db)
	ids := make([]string, 12)
	for i := range ids {
		ids[i] = fmt.Sprintf("docker-blob-%x", i*7919)
	}
	shuffled := func() []string {
		out := append([]string(nil), ids...)
		rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
		return out
	}
	enqueue := func() error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var contents []StoredContent
		for _, id := range shuffled() {
			contents = append(contents, StoredContent{TenantID: f.tenant, RepositoryID: f.repo, StorageID: id})
		}
		if err := queueContent(ctx, tx, contents, uuid.Nil, 0); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := enqueue(); err != nil {
		t.Fatal(err)
	}
	hold := func() error {
		held, err := queue.Hold(ctx, f.tenant, f.repo, shuffled(), false)
		if err == nil && len(held) != len(ids) {
			err = fmt.Errorf("held %d of %d", len(held), len(ids))
		}
		return err
	}
	var wg sync.WaitGroup
	for _, work := range []func() error{hold, hold, hold, enqueue, enqueue} {
		wg.Go(func() {
			for range 60 {
				if err := work(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()

	// What was held last is not due for a while
	if err := hold(); err != nil {
		t.Fatal(err)
	}
	var due int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM content_deletions WHERE repository_id = $1 AND next_attempt_at < $2`,
		f.repo, time.Now().Add(holdTime/2)).Scan(&due); err != nil || due != 0 {
		t.Errorf("%d entries are still due, %v", due, err)
	}
}
