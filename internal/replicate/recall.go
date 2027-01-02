package replicate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/promotion/proof"
	"github.com/securestor/securestor/internal/replicate/receipt"
	"golang.org/x/sync/errgroup"
)

// ErrCopiesOn refuses a recall while files are still being copied.
var ErrCopiesOn = errors.New("turn copying off first; new copies would be made while the old ones are removed")

// ErrNoRecall means that there is no such recall, or that it cannot be changed any more.
var ErrNoRecall = errors.New("no such recall, or it has finished")

// proxyDir holds copies of packages fetched for no particular repository.
// Before copy policies, all fetched packages were copied there.
const proxyDir = "proxy"

const (
	temporaryNote = "This folder is in the temporary storage of a server and was not checked. It is deleted with the server, " +
		"and every server has one of its own."
	commonFolderNote = "The folder proxy/ on this target was left. It holds packages fetched from remote registries that are not assigned to a repository, " +
		"and may include some that an earlier version fetched for this one. A recall for the whole tenant removes them."
	sharedFolderNote = "The folder proxy/ on this target was left, because another tenant uses this target too. " +
		"It holds packages fetched from remote registries, and does not say for which tenant."
)

// RecallTarget is one target of a recall and how far it is.
type RecallTarget struct {
	NodeID string `json:"node_id"`
	receipt.Target
	Done  bool   `json:"done"` // nothing is left, as of CheckedAt
	Error string `json:"error,omitempty"`
}

// Recall is a request to remove all copies of a tenant or a repository.
type Recall struct {
	ID             uuid.UUID      `json:"id"`
	TenantID       uuid.UUID      `json:"-"`
	RepositoryID   *uuid.UUID     `json:"repository_id,omitempty"`
	RepositoryName string         `json:"repository_name,omitempty"`
	State          string         `json:"state"` // open, done, cancelled
	Attempts       int            `json:"attempts"`
	NextAttemptAt  time.Time      `json:"next_attempt_at"`
	Targets        []RecallTarget `json:"targets"`
	WaitingFor     string         `json:"waiting_for,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	FinishedAt     *time.Time     `json:"finished_at,omitempty"`
	HasReceipt     bool           `json:"has_receipt"`
	// NodesOnly: the repository has moved to another storage zone. Copies in
	// zones are not part of it.
	NodesOnly bool `json:"-"`
}

func (r *Recall) repository() uuid.UUID {
	if r.RepositoryID == nil {
		return uuid.Nil
	}
	return *r.RepositoryID
}

const recallColumns = `recall_id, tenant_id, repository_id, repository_name, state, attempts, next_attempt_at, targets, waiting_for,
	created_at, finished_at, receipt IS NOT NULL, nodes_only`

func scanRecall(row interface{ Scan(...any) error }) (*Recall, error) {
	var r Recall
	var targets []byte
	var repo uuid.NullUUID
	var finished sql.NullTime
	if err := row.Scan(&r.ID, &r.TenantID, &repo, &r.RepositoryName, &r.State, &r.Attempts, &r.NextAttemptAt, &targets, &r.WaitingFor,
		&r.CreatedAt, &finished, &r.HasReceipt, &r.NodesOnly); err != nil {
		return nil, err
	}
	if repo.Valid {
		r.RepositoryID = &repo.UUID
	}
	if finished.Valid {
		r.FinishedAt = &finished.Time
	}
	return &r, json.Unmarshal(targets, &r.Targets)
}

// ZoneCopies are the copies in storage zones, see package zones.
type ZoneCopies interface {
	// CopyZones lists the zones with copies of a tenant, or of one repository.
	CopyZones(ctx context.Context, tenantID, repositoryID uuid.UUID) ([]RecallTarget, error)
	// RemoveCopies removes them from one zone and says how many are left.
	RemoveCopies(ctx context.Context, tenantID, repositoryID, zoneID uuid.UUID) (removed, left int, err error)
}

// Recalls removes copies in the background until none is left on any target,
// and signs a receipt for it.
type Recalls struct {
	DB     *sql.DB
	Copies *Copies
	// Zones removes copies in storage zones; nil: there are none.
	Zones  ZoneCopies
	Signer proof.Signer // nil: no receipts
	// OnDone, if set, is told about each finished recall.
	OnDone func(ctx context.Context, r *Recall)
}

// Request starts a recall for the tenant, or with a repositoryID for one
// repository. Copying must be off. A recall that is open already is returned.
func (m *Recalls) Request(ctx context.Context, tenantID, repositoryID uuid.UUID) (*Recall, error) {
	return m.request(ctx, tenantID, repositoryID, false)
}

// RequestNodes is Request for the storage nodes alone, for a repository whose
// storage zone does not use them.
func (m *Recalls) RequestNodes(ctx context.Context, tenantID, repositoryID uuid.UUID) (*Recall, error) {
	return m.request(ctx, tenantID, repositoryID, true)
}

func (m *Recalls) request(ctx context.Context, tenantID, repositoryID uuid.UUID, nodesOnly bool) (*Recall, error) {
	ctx = database.WithTenantScope(ctx, tenantID)
	// Written down now: a target that is taken out of the settings later still has copies
	nodes, err := m.nodes(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	targets := []RecallTarget{}
	for _, n := range nodes {
		targets = append(targets, newRecallTarget(n))
	}
	if m.Zones != nil && !nodesOnly {
		places, err := m.Zones.CopyZones(ctx, tenantID, repositoryID)
		if err != nil {
			return nil, err
		}
		targets = append(targets, places...)
	}
	first, err := json.Marshal(targets)
	if err != nil {
		return nil, err
	}
	var r *Recall
	err = inTx(ctx, m.DB, func(tx *sql.Tx) error {
		if err := lockSettings(ctx, tx, tenantID); err != nil {
			return err
		}
		s, err := ReadState(ctx, tx, tenantID, repositoryID)
		if err != nil {
			return err
		}
		if nodesOnly && s.nodesOn() || !nodesOnly && s.On() {
			return ErrCopiesOn
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO copy_recalls (tenant_id, repository_id, repository_name, targets, nodes_only)
			VALUES ($1, NULLIF($2, $3::uuid), COALESCE((SELECT name FROM repositories WHERE tenant_id = $1 AND repository_id = $2), ''), $4, $5)
			ON CONFLICT DO NOTHING`, tenantID, repositoryID, uuid.Nil, first, nodesOnly); err != nil {
			return err
		}
		if !nodesOnly {
			// One for the nodes alone may be open already
			if _, err := tx.ExecContext(ctx, `UPDATE copy_recalls SET nodes_only = false, next_attempt_at = now()
				WHERE tenant_id = $1 AND COALESCE(repository_id, $3::uuid) = $2 AND state = 'open' AND nodes_only`, tenantID, repositoryID, uuid.Nil); err != nil {
				return err
			}
		}
		r, err = scanRecall(tx.QueryRowContext(ctx, `SELECT `+recallColumns+` FROM copy_recalls
			WHERE tenant_id = $1 AND COALESCE(repository_id, $3::uuid) = $2 AND state = 'open'`, tenantID, repositoryID, uuid.Nil))
		return err
	})
	return r, err
}

// List returns a tenant's latest recalls, those of one repository if given.
func (m *Recalls) List(ctx context.Context, tenantID, repositoryID uuid.UUID, limit int) ([]Recall, error) {
	rows, err := m.DB.QueryContext(database.WithTenantScope(ctx, tenantID), `SELECT `+recallColumns+` FROM copy_recalls
		WHERE tenant_id = $1 AND ($2 = $3::uuid OR repository_id = $2) ORDER BY created_at DESC LIMIT $4`, tenantID, repositoryID, uuid.Nil, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Recall{}
	for rows.Next() {
		r, err := scanRecall(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// Receipt returns the signed receipt of a finished recall.
func (m *Recalls) Receipt(ctx context.Context, tenantID, recallID uuid.UUID) ([]byte, error) {
	var doc []byte
	err := m.DB.QueryRowContext(database.WithTenantScope(ctx, tenantID),
		`SELECT receipt FROM copy_recalls WHERE tenant_id = $1 AND recall_id = $2 AND receipt IS NOT NULL`, tenantID, recallID).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoRecall
	}
	return doc, err
}

// Cancel ends an open recall, for example when a target will never be back.
// Copies that were removed already stay removed.
func (m *Recalls) Cancel(ctx context.Context, tenantID, recallID uuid.UUID) error {
	res, err := m.DB.ExecContext(database.WithTenantScope(ctx, tenantID), `
		UPDATE copy_recalls SET state = 'cancelled', finished_at = now() WHERE tenant_id = $1 AND recall_id = $2 AND state = 'open'`, tenantID, recallID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoRecall
	}
	return nil
}

// recallLease is longer than one attempt can take.
const recallLease = treeRemovalTimeout + 5*time.Minute

// Run works on recalls until ctx ends. One server at a time runs it.
func (m *Recalls) Run(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		if err := m.RunDue(ctx); err != nil && ctx.Err() == nil {
			slog.ErrorContext(ctx, "recall of copies failed", "component", "replication", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// RunDue makes one attempt at every recall that is due.
func (m *Recalls) RunDue(ctx context.Context) error {
	ctx = database.WithSystemScope(ctx)
	if _, err := m.DB.ExecContext(ctx, `DELETE FROM copies_in_progress WHERE expires_at < now()`); err != nil {
		return err
	}
	for {
		// A lease that has not ended belongs to a server that may still remove
		// copies, even if it no longer has the job
		r, err := scanRecall(m.DB.QueryRowContext(ctx, `
			UPDATE copy_recalls SET attempts = attempts + 1, lease_until = now() + $1 * INTERVAL '1 second'
			WHERE recall_id = (SELECT recall_id FROM copy_recalls
				WHERE state = 'open' AND next_attempt_at <= now() AND (lease_until IS NULL OR lease_until < now())
				ORDER BY next_attempt_at LIMIT 1 FOR UPDATE SKIP LOCKED)
			RETURNING `+recallColumns, int(recallLease.Seconds())))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := m.attempt(ctx, r); err != nil {
			return fmt.Errorf("recall %s: %w", r.ID, err)
		}
	}
}

func (m *Recalls) attempt(ctx context.Context, r *Recall) error {
	err := m.work(ctx, r)
	if err != nil {
		r.WaitingFor = "an error on the server: " + err.Error()
	}
	wait := min(time.Hour, 15*time.Second<<min(r.Attempts-1, 8))
	if err == nil && r.WaitingFor == waitForCopies {
		wait = 10 * time.Second
	}
	targets, jerr := json.Marshal(r.Targets)
	if jerr != nil {
		return jerr
	}
	done := err == nil && r.WaitingFor == ""
	var doc []byte
	if done {
		if doc, err = m.sign(r); err != nil {
			return err // the lease ends, and it is tried again
		}
	}
	// Also when the server is being stopped: the lease must not stay
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	saved := false
	serr := inTx(sctx, m.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(sctx, `
			UPDATE copy_recalls SET lease_until = NULL, targets = $2, waiting_for = left($3, 1000), next_attempt_at = now() + $4 * INTERVAL '1 second'
			WHERE recall_id = $1`, r.ID, targets, r.WaitingFor, int(wait.Seconds())); err != nil {
			return err
		}
		if !done {
			return nil
		}
		// Cancelled meanwhile: that stands
		res, err := tx.ExecContext(sctx, `UPDATE copy_recalls SET state = 'done', finished_at = $2, receipt = $3 WHERE recall_id = $1 AND state = 'open'`,
			r.ID, *r.FinishedAt, doc)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		saved = n == 1
		return nil
	})
	if serr != nil {
		return serr
	}
	if saved {
		r.State, r.HasReceipt = "done", doc != nil
		if m.OnDone != nil {
			m.OnDone(sctx, r)
		}
	}
	return nil
}

func (m *Recalls) sign(r *Recall) ([]byte, error) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	r.FinishedAt = &now
	if m.Signer == nil {
		return nil, nil
	}
	rec := receipt.Recall{ID: r.ID, TenantID: r.TenantID, RepositoryID: r.RepositoryID, RepositoryName: r.RepositoryName,
		RequestedAt: r.CreatedAt.UTC(), FinishedAt: now, Targets: []receipt.Target{}, Limits: receipt.Limits}
	for _, t := range r.Targets {
		rec.Targets = append(rec.Targets, t.Target)
	}
	return receipt.Sign(m.Signer, rec)
}

const waitForCopies = "copies that are still being made"

// work removes the copies from every target. r.WaitingFor says why it is not finished.
func (m *Recalls) work(ctx context.Context, r *Recall) error {
	r.WaitingFor = ""
	s, err := ReadState(ctx, m.DB, r.TenantID, r.repository())
	if err != nil && !errors.Is(err, ErrNoRepository) { // a deleted repository gets no copies
		return err
	}
	if err == nil && (r.NodesOnly && s.nodesOn() || !r.NodesOnly && s.On()) {
		return errors.New("copying is on")
	}
	var making bool
	if err := m.DB.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM copies_in_progress
			WHERE tenant_id = $1 AND expires_at >= now() AND ($2 = $3::uuid OR repository_id = $2))`,
		r.TenantID, r.repository(), uuid.Nil).Scan(&making); err != nil {
		return err
	}
	if making {
		r.WaitingFor = waitForCopies
		return nil
	}

	known, err := m.repositories(ctx, r)
	if err != nil {
		return err
	}
	nodes, err := m.nodes(ctx, r.TenantID)
	if err != nil {
		return err
	}
	before := map[string]RecallTarget{}
	for _, t := range r.Targets {
		before[t.NodeID] = t
	}
	targets := make([]RecallTarget, len(nodes))
	folders := make([][]string, len(nodes))
	for i, n := range nodes {
		dirs := make([]string, len(known), len(known)+1)
		for j, id := range known {
			dirs[j] = id.String()
		}
		t := newRecallTarget(n)
		if old, ok := before[n.ID]; ok && old.Location == t.Location { // counts go on from the last attempt
			t.FilesRemoved, t.VersionsRemoved = old.FilesRemoved, old.VersionsRemoved
		}
		if r.RepositoryID == nil {
			shared, err := m.shared(ctx, r.TenantID, n)
			if err != nil {
				return err
			}
			if !shared {
				dirs = append(dirs, proxyDir)
			}
		}
		targets[i], folders[i] = t, dirs
	}
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			nctx, cancel := context.WithTimeout(ctx, treeRemovalTimeout)
			defer cancel()
			t := &targets[i]
			if n.Temporary() {
				t.Note, t.Done, t.CheckedAt = temporaryNote, true, time.Now().UTC()
				return
			}
			var err error
			if n.remote() {
				err = n.recallBucket(nctx, folders[i], &t.Target)
			} else {
				err = m.Copies.recallFolder(nctx, n, folders[i], &t.Target)
			}
			if err != nil {
				t.Error = err.Error()
				return
			}
			if !slices.Contains(folders[i], proxyDir) {
				left, err := n.has(nctx, proxyDir)
				if err != nil {
					t.Error = err.Error()
					return
				}
				if left {
					t.Note = commonFolderNote
					if r.RepositoryID == nil {
						t.Note = sharedFolderNote
					}
				}
			}
			t.Done, t.CheckedAt = true, time.Now().UTC()
		}()
	}
	wg.Wait()
	if m.Zones != nil && !r.NodesOnly {
		places, err := m.recallZones(ctx, r, before)
		if err != nil {
			return err
		}
		targets = append(targets, places...)
	}
	// Taking a target out of the settings does not remove the copies on it
	for _, old := range r.Targets {
		if !old.Done && !slices.ContainsFunc(targets, func(t RecallTarget) bool { return t.NodeID == old.NodeID && t.Location == old.Location }) {
			old.Error = "it was taken out of the settings, or its address was changed, before its copies were removed"
			targets = append(targets, old)
		}
	}
	r.Targets = targets
	var open []string
	for _, t := range targets {
		if !t.Done {
			open = append(open, t.Name)
		}
	}
	r.WaitingFor = strings.Join(open, ", ")
	return nil
}

// zoneNote is on the receipt for copies in a bucket.
const zoneNote = "Every copy in this storage zone was encrypted with the key of the zone. If the bucket keeps older versions, " +
	"those are unreadable without that key."

// recallZones removes the copies in storage zones, also those that earlier
// attempts have found.
func (m *Recalls) recallZones(ctx context.Context, r *Recall, before map[string]RecallTarget) ([]RecallTarget, error) {
	places, err := m.Zones.CopyZones(ctx, r.TenantID, r.repository())
	if err != nil {
		return nil, err
	}
	for _, t := range r.Targets {
		if strings.HasPrefix(t.Location, "storage zone ") && !slices.ContainsFunc(places, func(p RecallTarget) bool { return p.NodeID == t.NodeID }) {
			places = append(places, t)
		}
	}
	for i := range places {
		t := &places[i]
		t.FilesRemoved, t.Done, t.Error = before[t.NodeID].FilesRemoved, false, ""
		id, err := uuid.Parse(t.NodeID)
		if err != nil {
			return nil, err
		}
		zctx, cancel := context.WithTimeout(ctx, treeRemovalTimeout)
		removed, left, err := m.Zones.RemoveCopies(zctx, r.TenantID, r.repository(), id)
		cancel()
		t.FilesRemoved += removed
		switch {
		case err != nil:
			t.Error = err.Error()
		case left > 0:
			t.Error = fmt.Sprintf("%d copies are not removed yet", left)
		default:
			t.Done, t.CheckedAt = true, time.Now().UTC()
			if t.Kind == "bucket" {
				t.Note = zoneNote
			}
		}
	}
	return places, nil
}

// nodes lists the tenant's nodes that can hold copies, also switched-off ones.
func (m *Recalls) nodes(ctx context.Context, tenantID uuid.UUID) ([]StorageNode, error) {
	nodes, err := queryNodes(ctx, m.DB, tenantID.String(), false)
	return slices.DeleteFunc(nodes, func(n StorageNode) bool { return n.NodeType == "gcs" || n.NodeType == "azure" }), err
}

func newRecallTarget(n StorageNode) RecallTarget {
	t := RecallTarget{NodeID: n.ID, Target: receipt.Target{Name: n.NodeName, Kind: "folder", Location: n.Path}}
	if n.remote() {
		t.Kind, t.Location = "bucket", n.address()
	}
	return t
}

// repositories lists those whose copies are recalled, with deleted ones whose
// content is still being removed.
func (m *Recalls) repositories(ctx context.Context, r *Recall) ([]uuid.UUID, error) {
	if r.RepositoryID != nil {
		return []uuid.UUID{*r.RepositoryID}, nil
	}
	rows, err := m.DB.QueryContext(ctx, `
		SELECT repository_id FROM repositories WHERE tenant_id = $1
		UNION SELECT repository_id FROM content_deletions WHERE tenant_id = $1`, r.TenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// shared reports whether another tenant's node is the same place.
func (m *Recalls) shared(ctx context.Context, tenantID uuid.UUID, n StorageNode) (bool, error) {
	rows, err := m.DB.QueryContext(ctx, `
		SELECT node_path, COALESCE(node_type, ''), COALESCE(s3_endpoint, ''), COALESCE(s3_bucket, ''), COALESCE(s3_path_prefix, '')
		FROM replication_nodes WHERE tenant_id <> $1`, tenantID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var o StorageNode
		if err := rows.Scan(&o.Path, &o.NodeType, &o.S3Endpoint, &o.S3Bucket, &o.S3PathPrefix); err != nil {
			return false, err
		}
		if o.remote() != n.remote() {
			continue
		}
		if n.remote() && o.address() == n.address() || !n.remote() && filepath.Clean(o.Path) == filepath.Clean(n.Path) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// has reports whether there is anything in a folder of the node.
func (n StorageNode) has(ctx context.Context, dir string) (bool, error) {
	if n.remote() {
		keys, err := n.listObjects(ctx, dir+"/")
		return len(keys) > 0, err
	}
	entries, err := os.ReadDir(filepath.Join(n.Path, dir))
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return len(entries) > 0, err
}

// address names a bucket and folder, without credentials.
func (n StorageNode) address() string {
	host := "s3"
	if u, err := url.Parse(n.S3Endpoint); err == nil && u.Host != "" {
		host = u.Scheme + "://" + u.Host
	}
	return strings.TrimSuffix(host+"/"+n.S3Bucket+"/"+strings.Trim(path.Clean("/"+n.S3PathPrefix), "/"), "/")
}

// recallFolder removes folders below a local node and looks that they are gone.
func (c *Copies) recallFolder(ctx context.Context, n StorageNode, dirs []string, t *receipt.Target) error {
	t.OlderVersions = receipt.VersionsNone
	entries, err := os.ReadDir(n.Path)
	if errors.Is(err, fs.ErrNotExist) && !n.marked() || err == nil && len(entries) == 0 && !n.marked() {
		t.Note = "The folder is empty or missing, and SecureStor has no record of having written to it."
		return nil
	}
	// The files are counted before; a folder that is not mounted is found by removeLocal
	found := 0
	for _, dir := range dirs {
		err := filepath.WalkDir(filepath.Join(n.Path, dir), func(_ string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err == nil && !d.IsDir() {
				found++
			}
			return errors.Join(err, ctx.Err())
		})
		if err != nil {
			return err
		}
	}
	if err := c.removeLocal(ctx, n, dirs); err != nil {
		return err
	}
	for _, dir := range dirs {
		if _, err := os.Lstat(filepath.Join(n.Path, dir)); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s is still there after its removal", dir)
		}
	}
	t.FilesRemoved += found
	return nil
}

// recallBucket removes everything below the folders dirs, older versions
// included, and looks that it is gone.
func (n StorageNode) recallBucket(ctx context.Context, dirs []string, t *receipt.Target) error {
	client, err := (&ReplicationService{}).createS3Client(ctx, n)
	if err != nil {
		return err
	}
	own := strings.TrimSuffix(path.Join(n.S3PathPrefix, "x"), "x")
	t.OlderVersions = receipt.VersionsNone
	for _, dir := range dirs {
		prefix := own + dir + "/"
		keys, err := n.listObjects(ctx, dir+"/")
		if err != nil {
			return err
		}
		done, err := eachOf(ctx, len(keys), func(ctx context.Context, i int) error {
			_, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(n.S3Bucket), Key: aws.String(own + keys[i])})
			return err
		})
		t.FilesRemoved += done
		if err != nil {
			return fmt.Errorf("delete from the bucket: %w", err)
		}

		versions, err := n.versions(ctx, client, prefix)
		if errors.Is(err, errNoVersions) {
			t.OlderVersions = receipt.VersionsNotChecked
		} else if err != nil {
			return err
		}
		var older atomic.Int64
		// Versions of one file one after another: some stores make the next one
		// the current version, and fail when that is deleted at the same time
		files := map[string][]objectVersion{}
		for _, v := range versions {
			files[aws.ToString(v.key)] = append(files[aws.ToString(v.key)], v)
		}
		names := slices.Collect(maps.Keys(files))
		_, err = eachOf(ctx, len(names), func(ctx context.Context, i int) error {
			for _, v := range files[names[i]] {
				if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(n.S3Bucket), Key: v.key, VersionId: v.id}); err != nil {
					return err
				}
				if !v.marker {
					older.Add(1)
				}
			}
			return nil
		})
		t.VersionsRemoved += int(older.Load())
		if err != nil {
			return fmt.Errorf("the bucket keeps older versions that could not be deleted: %w", err)
		}
		// Look again: that a delete succeeded does not say that nothing is left
		if keys, err = n.listObjects(ctx, dir+"/"); err != nil {
			return err
		}
		if len(versions) > 0 {
			if versions, err = n.versions(ctx, client, prefix); err != nil {
				return err
			}
		}
		if left := len(keys) + len(versions); left > 0 {
			return fmt.Errorf("%d files or older versions are still there after their removal", left)
		}
	}
	return nil
}

// eachOf calls fn for 0 to n-1, a few at a time, until one fails. It returns
// how many succeeded.
func eachOf(ctx context.Context, n int, fn func(ctx context.Context, i int) error) (int, error) {
	var done atomic.Int64
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(8)
	for i := range n {
		if gctx.Err() != nil {
			break
		}
		g.Go(func() error {
			err := fn(gctx, i)
			if err == nil {
				done.Add(1)
			}
			return err
		})
	}
	err := g.Wait()
	if err == nil {
		err = ctx.Err()
	}
	return int(done.Load()), err
}

type objectVersion struct {
	key, id *string
	marker  bool // says only that the file was deleted
}

// errNoVersions means that the store does not tell whether it keeps versions.
var errNoVersions = errors.New("the store does not list older versions")

// versions lists what a bucket with versioning still has below prefix.
func (n StorageNode) versions(ctx context.Context, client *s3.Client, prefix string) ([]objectVersion, error) {
	var out []objectVersion
	pages := s3.NewListObjectVersionsPaginator(client, &s3.ListObjectVersionsInput{Bucket: aws.String(n.S3Bucket), Prefix: aws.String(prefix)})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			var api smithy.APIError
			if !errors.As(err, &api) {
				return nil, fmt.Errorf("list older versions: %w", err)
			}
			switch api.ErrorCode() {
			case "NotImplemented", "MethodNotAllowed", "AccessDenied":
				// A bucket that never had versioning has none
				v, verr := client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(n.S3Bucket)})
				if verr == nil && v.Status == "" {
					return nil, nil
				}
				return nil, errNoVersions
			}
			return nil, fmt.Errorf("list older versions: %w", err)
		}
		for _, v := range page.Versions {
			out = append(out, objectVersion{key: v.Key, id: v.VersionId})
		}
		for _, v := range page.DeleteMarkers {
			out = append(out, objectVersion{key: v.Key, id: v.VersionId, marker: true})
		}
	}
	return out, nil
}
