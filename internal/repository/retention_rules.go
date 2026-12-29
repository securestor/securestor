package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Retention rules decide which artifact versions may be deleted, and runs
// record what each evaluation did. A version is protected, whatever the
// rule says, while a legal hold covers it, and by default while it belongs
// to a product release or to a build promoted to a lifecycle stage.

var (
	ErrRetentionRuleExists = errors.New("a retention rule with this name already exists")
	ErrRetentionScope      = errors.New("the repository does not exist in this organization")
)

// RetentionRule is a tenant's rule.
type RetentionRule struct {
	ID                 uuid.UUID  `json:"id"`
	Name               string     `json:"name"`
	Description        string     `json:"description"`
	Enabled            bool       `json:"enabled"`
	Mode               string     `json:"mode"` // report | delete
	RepositoryID       *uuid.UUID `json:"repository_id,omitempty"`
	RepositoryName     string     `json:"repository_name,omitempty"`
	ArtifactTypes      []string   `json:"artifact_types"`
	NamePattern        string     `json:"name_pattern"`
	MaxAgeDays         *int       `json:"max_age_days,omitempty"`
	KeepLatest         *int       `json:"keep_latest,omitempty"`
	ProtectReleased    bool       `json:"protect_released"`
	ProtectPromoted    bool       `json:"protect_promoted"`
	MaxDeletionsPerRun int        `json:"max_deletions_per_run"`
	CreatedBy          string     `json:"created_by,omitempty"`
	UpdatedBy          string     `json:"updated_by,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	LastRunAt          *time.Time `json:"last_run_at,omitempty"`
	LastRun            *RunTotals `json:"last_run,omitempty"`
}

// RetentionRuleInput is what a caller sets on a rule.
type RetentionRuleInput struct {
	Name               string
	Description        string
	Enabled            bool
	Mode               string
	RepositoryID       *uuid.UUID
	ArtifactTypes      []string
	NamePattern        string
	MaxAgeDays         *int
	KeepLatest         *int
	ProtectReleased    bool
	ProtectPromoted    bool
	MaxDeletionsPerRun int
}

// Validate reports the first problem with the input, as a message for the
// caller, or "".
func (in RetentionRuleInput) Validate() string {
	switch {
	case strings.TrimSpace(in.Name) == "" || len(in.Name) > 200:
		return "Give the rule a name of at most 200 characters"
	case in.Mode != "report" && in.Mode != "delete":
		return "mode must be report or delete"
	case in.MaxAgeDays == nil && in.KeepLatest == nil:
		return "Set an age limit, a number of versions to keep, or both"
	case in.MaxAgeDays != nil && (*in.MaxAgeDays < 1 || *in.MaxAgeDays > 36500):
		return "The age limit must be between 1 and 36500 days"
	case in.KeepLatest != nil && (*in.KeepLatest < 1 || *in.KeepLatest > 10000):
		return "The number of versions to keep must be between 1 and 10000"
	case in.MaxDeletionsPerRun < 1 || in.MaxDeletionsPerRun > 10000:
		return "The deletions per run must be between 1 and 10000"
	case len(in.NamePattern) > 255:
		return "The name pattern is too long"
	}
	return ""
}

// likePattern turns a name pattern with * wildcards into a LIKE pattern.
func likePattern(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(p)
	return strings.ReplaceAll(p, "*", "%")
}

// RetentionRuleRepository stores retention rules and runs and finds what a rule matches.
type RetentionRuleRepository struct{ db *sql.DB }

func NewRetentionRuleRepository(db *sql.DB) *RetentionRuleRepository {
	return &RetentionRuleRepository{db: db}
}

const ruleColumns = `
	r.rule_id, r.name, r.description, r.enabled, r.mode, r.repository_id, COALESCE(rp.name, ''),
	r.artifact_types, r.name_pattern, r.max_age_days, r.keep_latest, r.protect_released, r.protect_promoted,
	r.max_deletions_per_run, COALESCE(cu.username, ''), COALESCE(uu.username, ''), r.created_at, r.updated_at, r.last_run_at,
	lr.run_id, lr.status, lr.mode, lr.trigger, lr.started_at, lr.finished_at, lr.matched, lr.deleted, lr.bytes_freed,
	lr.protected, lr.failed, lr.deferred`

const ruleJoins = `
	FROM retention_rules r
	LEFT JOIN repositories rp ON rp.repository_id = r.repository_id
	LEFT JOIN users cu ON cu.user_id = r.created_by
	LEFT JOIN users uu ON uu.user_id = r.updated_by
	LEFT JOIN LATERAL (
		SELECT * FROM retention_runs x WHERE x.rule_id = r.rule_id ORDER BY x.started_at DESC LIMIT 1
	) lr ON true`

func scanRule(row rowScanner) (RetentionRule, error) {
	var r RetentionRule
	var types pq.StringArray
	var maxAge, keep sql.NullInt64
	var runID uuid.NullUUID
	var status, mode, trigger sql.NullString
	var started, finished sql.NullTime
	var matched, deleted, protected, failed, deferred sql.NullInt64
	var bytes sql.NullInt64
	err := row.Scan(&r.ID, &r.Name, &r.Description, &r.Enabled, &r.Mode, &r.RepositoryID, &r.RepositoryName,
		&types, &r.NamePattern, &maxAge, &keep, &r.ProtectReleased, &r.ProtectPromoted,
		&r.MaxDeletionsPerRun, &r.CreatedBy, &r.UpdatedBy, &r.CreatedAt, &r.UpdatedAt, &r.LastRunAt,
		&runID, &status, &mode, &trigger, &started, &finished, &matched, &deleted, &bytes,
		&protected, &failed, &deferred)
	if err != nil {
		return r, err
	}
	r.ArtifactTypes = []string(types)
	if r.ArtifactTypes == nil {
		r.ArtifactTypes = []string{}
	}
	if maxAge.Valid {
		v := int(maxAge.Int64)
		r.MaxAgeDays = &v
	}
	if keep.Valid {
		v := int(keep.Int64)
		r.KeepLatest = &v
	}
	if runID.Valid {
		t := RunTotals{ID: runID.UUID, Status: status.String, Mode: mode.String, Trigger: trigger.String,
			StartedAt: started.Time, Matched: int(matched.Int64), Deleted: int(deleted.Int64), BytesFreed: bytes.Int64,
			Protected: int(protected.Int64), Failed: int(failed.Int64), Deferred: int(deferred.Int64)}
		if finished.Valid {
			t.FinishedAt = &finished.Time
		}
		r.LastRun = &t
	}
	return r, nil
}

// ListRules returns the tenant's rules by name.
func (s *RetentionRuleRepository) ListRules(ctx context.Context, tenantID uuid.UUID) ([]RetentionRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+ruleColumns+ruleJoins+` WHERE r.tenant_id = $1 ORDER BY r.name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RetentionRule{}
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetRule returns one rule of the tenant, or ErrNotFound.
func (s *RetentionRuleRepository) GetRule(ctx context.Context, tenantID, ruleID uuid.UUID) (*RetentionRule, error) {
	r, err := scanRule(s.db.QueryRowContext(ctx, `SELECT `+ruleColumns+ruleJoins+` WHERE r.tenant_id = $1 AND r.rule_id = $2`, tenantID, ruleID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *RetentionRuleRepository) checkRepository(ctx context.Context, tenantID uuid.UUID, repositoryID *uuid.UUID) error {
	if repositoryID == nil {
		return nil
	}
	var ok bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM repositories WHERE repository_id = $1 AND tenant_id = $2)`,
		*repositoryID, tenantID).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrRetentionScope
	}
	return nil
}

func uniqueViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505"
}

func cleanTypes(types []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, t := range types {
		t = strings.ToLower(strings.TrimSpace(t))
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// CreateRule stores a new rule and returns its ID.
func (s *RetentionRuleRepository) CreateRule(ctx context.Context, tenantID, userID uuid.UUID, in RetentionRuleInput) (uuid.UUID, error) {
	if err := s.checkRepository(ctx, tenantID, in.RepositoryID); err != nil {
		return uuid.Nil, err
	}
	var id uuid.UUID
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO retention_rules (tenant_id, name, description, enabled, mode, repository_id, artifact_types, name_pattern,
			max_age_days, keep_latest, protect_released, protect_promoted, max_deletions_per_run, created_by, updated_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14)
		RETURNING rule_id`,
		tenantID, strings.TrimSpace(in.Name), strings.TrimSpace(in.Description), in.Enabled, in.Mode, in.RepositoryID,
		pq.Array(cleanTypes(in.ArtifactTypes)), strings.TrimSpace(in.NamePattern), in.MaxAgeDays, in.KeepLatest,
		in.ProtectReleased, in.ProtectPromoted, in.MaxDeletionsPerRun, userID).Scan(&id)
	if uniqueViolation(err) {
		return uuid.Nil, ErrRetentionRuleExists
	}
	return id, err
}

// UpdateRule replaces a rule's settings.
func (s *RetentionRuleRepository) UpdateRule(ctx context.Context, tenantID, ruleID, userID uuid.UUID, in RetentionRuleInput) error {
	if err := s.checkRepository(ctx, tenantID, in.RepositoryID); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE retention_rules SET name = $3, description = $4, enabled = $5, mode = $6, repository_id = $7,
			artifact_types = $8, name_pattern = $9, max_age_days = $10, keep_latest = $11, protect_released = $12,
			protect_promoted = $13, max_deletions_per_run = $14, updated_by = $15, updated_at = now()
		WHERE tenant_id = $1 AND rule_id = $2`,
		tenantID, ruleID, strings.TrimSpace(in.Name), strings.TrimSpace(in.Description), in.Enabled, in.Mode, in.RepositoryID,
		pq.Array(cleanTypes(in.ArtifactTypes)), strings.TrimSpace(in.NamePattern), in.MaxAgeDays, in.KeepLatest,
		in.ProtectReleased, in.ProtectPromoted, in.MaxDeletionsPerRun, userID)
	if uniqueViolation(err) {
		return ErrRetentionRuleExists
	}
	return expectRow(res, err)
}

// DeleteRule removes a rule. Its runs stay, under the rule's name.
func (s *RetentionRuleRepository) DeleteRule(ctx context.Context, tenantID, ruleID uuid.UUID) error {
	return expectRow(s.db.ExecContext(ctx, `DELETE FROM retention_rules WHERE tenant_id = $1 AND rule_id = $2`, tenantID, ruleID))
}

// Candidate is an artifact version a rule matches, and whether something
// protects it.
type Candidate struct {
	ArtifactID     uuid.UUID `json:"artifact_id"`
	RepositoryID   uuid.UUID `json:"repository_id"`
	RepositoryName string    `json:"repository"`
	Name           string    `json:"name"`
	Version        string    `json:"version"`
	Type           string    `json:"type"`
	Size           int64     `json:"size"`
	Checksum       string    `json:"checksum,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	// Rank is 1 for the newest version of the name in its repository, with
	// images that have no tag after those that do.
	Rank int `json:"rank"`
	// Protection is why the version must stay ("legal_hold", "release",
	// "promoted_build"), or "" when it may be deleted.
	Protection string `json:"protection,omitempty"`
}

// A multi-platform image is one version to its users but several records: the
// tag, whose child_digests name the platform images, and each of those under
// its digest, pushed before the tag. Retention treats them as one: a platform
// image stays as long as a version of the image refers to it.
const (
	// partOfImage holds for a record a that another record of the image names.
	partOfImage = `EXISTS (SELECT 1 FROM artifacts idx
		WHERE idx.tenant_id = a.tenant_id AND idx.repository_id = a.repository_id AND idx.name = a.name
		  AND idx.artifact_id <> a.artifact_id
		  AND idx.metadata @> jsonb_build_object('child_digests', jsonb_build_array(a.checksum)))`
	// untagged holds for an image record a without a tag of its own.
	untagged = `(a.metadata ? 'manifest_digest' AND a.version ~ '^sha256:[0-9a-f]{64}$')`

	// An untagged referrer stays while its declared subject is still an image
	// in this repository and image namespace. The subject may have arrived
	// before or after the referrer, and need not have a tag of its own.
	attachedToSubject = `(` + untagged + ` AND COALESCE(a.metadata->>'subject_digest', '') ~ '^sha256:[0-9a-f]{64}$'
		AND EXISTS (SELECT 1 FROM artifacts subject
			WHERE subject.tenant_id = a.tenant_id AND subject.repository_id = a.repository_id AND subject.name = a.name
			  AND subject.artifact_id <> a.artifact_id
			  AND subject.metadata @> jsonb_build_object('manifest_digest', a.metadata->>'subject_digest')))`
	// Both platform images and attached referrers belong to another version.
	// Separate NOT conditions, rather than negating an OR, can enable anti-joins.
	notImageDependent = `NOT ` + partOfImage + ` AND NOT ` + attachedToSubject
)

// untaggedGrace leaves a push time to finish: platform images arrive first,
// the tag that refers to them last.
const untaggedGrace = 24 * time.Hour

// Candidates returns the versions a rule matches, oldest first. Platform
// images and untagged referrers of an existing subject are not separate
// versions. Images without
// a tag count after all tagged ones, so they never push a tag out of the
// newest N.
func (s *RetentionRuleRepository) Candidates(ctx context.Context, tenantID uuid.UUID, r RetentionRule, now time.Time) ([]Candidate, error) {
	var cutoff interface{}
	if r.MaxAgeDays != nil {
		cutoff = now.Add(-time.Duration(*r.MaxAgeDays) * 24 * time.Hour)
	}
	var keep interface{}
	if r.KeepLatest != nil {
		keep = *r.KeepLatest
	}
	rows, err := s.db.QueryContext(ctx, `
		WITH scoped AS (
			SELECT a.artifact_id, a.repository_id, rp.name AS repo_name, a.name, a.version, a.type, a.size,
			       COALESCE(a.checksum, '') AS checksum, a.created_at,
			       `+untagged+` AS untagged,
			       row_number() OVER (PARTITION BY a.repository_id, a.name ORDER BY `+untagged+`, a.created_at DESC, a.artifact_id) AS rank
			FROM artifacts a
			JOIN repositories rp ON rp.repository_id = a.repository_id
			WHERE a.tenant_id = $1
			  AND ($2::uuid IS NULL OR a.repository_id = $2)
			  AND (cardinality($3::text[]) = 0 OR lower(a.type) = ANY($3))
			  AND ($4 = '' OR a.name LIKE $4)
			  AND `+notImageDependent+`
		)
		SELECT s.artifact_id, s.repository_id, s.repo_name, s.name, s.version, s.type, s.size, s.checksum, s.created_at, s.rank,
		       CASE
		         WHEN legal_hold_covers($1, s.repository_id, s.artifact_id) THEN 'legal_hold'
		         WHEN EXISTS (SELECT 1 FROM product_release_artifacts pra JOIN product_releases r ON r.release_id = pra.release_id
		                      WHERE pra.tenant_id = $1 AND pra.artifact_id = s.artifact_id
		                        AND ($7 OR r.protection_lifted_at IS NULL
		                             AND release_keep_until(r.status, r.released_at, r.support_until, r.created_at) >= current_date)) THEN 'release'
		         WHEN $8 AND EXISTS (SELECT 1 FROM build_artifacts ba JOIN build_stages bs ON bs.build_id = ba.build_id
		                             WHERE ba.tenant_id = $1 AND ba.artifact_id = s.artifact_id) THEN 'promoted_build'
		         ELSE ''
		       END
		FROM scoped s
		WHERE ($5::timestamptz IS NULL OR s.created_at < $5)
		  AND ($6::int IS NULL OR s.rank > $6)
		  AND NOT (s.untagged AND s.created_at > $9)
		ORDER BY s.created_at, s.artifact_id`,
		tenantID, r.RepositoryID, pq.Array(cleanTypes(r.ArtifactTypes)), likePattern(r.NamePattern),
		cutoff, keep, r.ProtectReleased, r.ProtectPromoted, now.Add(-untaggedGrace))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Candidate{}
	for rows.Next() {
		var c Candidate
		if err := rows.Scan(&c.ArtifactID, &c.RepositoryID, &c.RepositoryName, &c.Name, &c.Version, &c.Type, &c.Size,
			&c.Checksum, &c.CreatedAt, &c.Rank, &c.Protection); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// NameCount is an artifact name and how many versions it has.
type NameCount struct {
	Name     string `json:"name"`
	Versions int    `json:"versions"`
}

// RuleScope says what a rule looks at, step by step, so that a rule that
// matches nothing can be explained. Platform images of a multi-platform image
// do not count, as in Candidates.
type RuleScope struct {
	InRepository int         `json:"in_repository"` // versions in the repository, or in all
	OfType       int         `json:"of_type"`       // of those, of the rule's types
	Named        int         `json:"named"`         // of those, with a name the pattern matches
	OldEnough    int         `json:"old_enough"`    // of those, past the age limit (all without one)
	BeyondNewest int         `json:"beyond_newest"` // of Named, not among the newest N (all without N)
	OldestAt     *time.Time  `json:"oldest_at,omitempty"`
	Types        []string    `json:"types"` // types in the repository
	Names        []NameCount `json:"names"` // names of the rule's types, most versions first
}

const maxScopeNames = 12

// Scope counts what the rule looks at.
func (s *RetentionRuleRepository) Scope(ctx context.Context, tenantID uuid.UUID, r RetentionRule, now time.Time) (*RuleScope, error) {
	var cutoff, keep interface{}
	if r.MaxAgeDays != nil {
		cutoff = now.Add(-time.Duration(*r.MaxAgeDays) * 24 * time.Hour)
	}
	if r.KeepLatest != nil {
		keep = *r.KeepLatest
	}
	out := RuleScope{Types: []string{}, Names: []NameCount{}}
	var oldest sql.NullTime
	var names []byte
	err := s.db.QueryRowContext(ctx, `
		WITH versions AS (
			SELECT a.name, lower(a.type) AS type, a.created_at,
			       cardinality($3::text[]) = 0 OR lower(a.type) = ANY($3) AS of_type,
			       $4 = '' OR a.name LIKE $4 AS named,
			       row_number() OVER (PARTITION BY a.repository_id, a.name ORDER BY `+untagged+`, a.created_at DESC, a.artifact_id) AS rank
			FROM artifacts a
			WHERE a.tenant_id = $1 AND ($2::uuid IS NULL OR a.repository_id = $2) AND `+notImageDependent+`
		)
		SELECT count(*), count(*) FILTER (WHERE of_type), count(*) FILTER (WHERE of_type AND named),
		       count(*) FILTER (WHERE of_type AND named AND ($5::timestamptz IS NULL OR created_at < $5)),
		       count(*) FILTER (WHERE of_type AND named AND ($6::int IS NULL OR rank > $6)),
		       min(created_at) FILTER (WHERE of_type AND named),
		       COALESCE(array_agg(DISTINCT type) FILTER (WHERE type <> ''), '{}'),
		       COALESCE((SELECT json_agg(n) FROM (
		           SELECT name, count(*) AS versions FROM versions WHERE of_type GROUP BY name ORDER BY count(*) DESC, name LIMIT $7) n), '[]')
		FROM versions`,
		tenantID, r.RepositoryID, pq.Array(cleanTypes(r.ArtifactTypes)), likePattern(r.NamePattern), cutoff, keep, maxScopeNames,
	).Scan(&out.InRepository, &out.OfType, &out.Named, &out.OldEnough, &out.BeyondNewest, &oldest, pq.Array(&out.Types), &names)
	if err != nil {
		return nil, err
	}
	if oldest.Valid {
		out.OldestAt = &oldest.Time
	}
	return &out, json.Unmarshal(names, &out.Names)
}

// DeleteCandidate deletes one version in its own transaction and returns
// the stored content no other version points at, for the caller to purge
// after the commit. ErrUnderLegalHold means a hold covers it (placed since
// it was matched, perhaps), ErrReleased that a product release needs it: nothing
// was deleted. ErrNotFound means it is gone,
// or a tag or subject pushed since then now keeps it.
func (s *RetentionRuleRepository) DeleteCandidate(ctx context.Context, tenantID uuid.UUID, c Candidate) ([]StoredContent, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	held, err := underLegalHoldCtx(ctx, tx, tenantID, c.RepositoryID, &c.ArtifactID)
	if err != nil {
		return nil, err
	}
	if held {
		return nil, ErrUnderLegalHold
	}
	contents, err := storedContentOf(ctx, tx, tenantID, []uuid.UUID{c.ArtifactID})
	if err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM artifacts a WHERE a.tenant_id = $1 AND a.artifact_id = $2 AND `+notImageDependent, tenantID, c.ArtifactID)
	if IsLegalHoldViolation(err) {
		return nil, ErrUnderLegalHold
	}
	if released := ReleaseViolation(err); released != nil {
		return nil, released
	}
	if err := expectRow(res, err); err != nil {
		return nil, err
	}
	orphans, err := unreferenced(ctx, tx, contents)
	if err != nil {
		return nil, err
	}
	if err := queueContent(ctx, tx, orphans, uuid.Nil, ownRemoval); err != nil {
		return nil, err
	}
	return orphans, tx.Commit()
}

// RunTotals summarises a run.
type RunTotals struct {
	ID          uuid.UUID  `json:"id"`
	RuleID      *uuid.UUID `json:"rule_id,omitempty"`
	RuleName    string     `json:"rule_name,omitempty"`
	Mode        string     `json:"mode"`
	Trigger     string     `json:"trigger"`
	TriggeredBy string     `json:"triggered_by,omitempty"`
	Status      string     `json:"status"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Matched     int        `json:"matched"`
	Deleted     int        `json:"deleted"`
	BytesFreed  int64      `json:"bytes_freed"`
	Protected   int        `json:"protected"`
	Failed      int        `json:"failed"`
	Deferred    int        `json:"deferred"`
	Error       string     `json:"error,omitempty"`
}

// RunItem is what a run did to one version.
type RunItem struct {
	ArtifactID   uuid.UUID  `json:"artifact_id"`
	RepositoryID *uuid.UUID `json:"repository_id,omitempty"`
	Name         string     `json:"name"`
	Version      string     `json:"version"`
	Size         int64      `json:"size"`
	Checksum     string     `json:"checksum,omitempty"`
	Outcome      string     `json:"outcome"`
	Reason       string     `json:"reason,omitempty"`
}

// StartRun records the start of a run and returns its ID.
func (s *RetentionRuleRepository) StartRun(ctx context.Context, tenantID uuid.UUID, r RetentionRule, trigger string, by *uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO retention_runs (tenant_id, rule_id, rule_name, mode, trigger, triggered_by)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING run_id`,
		tenantID, r.ID, r.Name, r.Mode, trigger, by).Scan(&id)
	return id, err
}

// maxRunItems bounds the per-version record of one run.
const maxRunItems = 10000

// FinishRun stores a run's items and totals and stamps the rule.
func (s *RetentionRuleRepository) FinishRun(ctx context.Context, tenantID, runID uuid.UUID, ruleID *uuid.UUID, t RunTotals, items []RunItem) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(items) > maxRunItems {
		items = items[:maxRunItems]
	}
	if len(items) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO retention_run_items (run_id, tenant_id, artifact_id, repository_id, name, version, size, checksum, outcome, reason)
			VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), $9, $10) ON CONFLICT DO NOTHING`)
		if err != nil {
			return err
		}
		for _, it := range items {
			if _, err := stmt.ExecContext(ctx, runID, tenantID, it.ArtifactID, it.RepositoryID, it.Name, it.Version, it.Size, it.Checksum, it.Outcome, it.Reason); err != nil {
				stmt.Close()
				return err
			}
		}
		stmt.Close()
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE retention_runs SET status = $3, finished_at = now(), matched = $4, deleted = $5, bytes_freed = $6,
			protected = $7, failed = $8, deferred = $9, error = NULLIF($10, '')
		WHERE tenant_id = $1 AND run_id = $2`,
		tenantID, runID, t.Status, t.Matched, t.Deleted, t.BytesFreed, t.Protected, t.Failed, t.Deferred, t.Error); err != nil {
		return err
	}
	if ruleID != nil {
		if _, err := tx.ExecContext(ctx, `UPDATE retention_rules SET last_run_at = now() WHERE tenant_id = $1 AND rule_id = $2`, tenantID, *ruleID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const runColumns = `
	x.run_id, x.rule_id, x.rule_name, x.mode, x.trigger, COALESCE(u.username, ''), x.status, x.started_at, x.finished_at,
	x.matched, x.deleted, x.bytes_freed, x.protected, x.failed, x.deferred, COALESCE(x.error, '')
	FROM retention_runs x LEFT JOIN users u ON u.user_id = x.triggered_by`

func scanRun(row rowScanner) (RunTotals, error) {
	var t RunTotals
	err := row.Scan(&t.ID, &t.RuleID, &t.RuleName, &t.Mode, &t.Trigger, &t.TriggeredBy, &t.Status, &t.StartedAt, &t.FinishedAt,
		&t.Matched, &t.Deleted, &t.BytesFreed, &t.Protected, &t.Failed, &t.Deferred, &t.Error)
	return t, err
}

// ListRuns returns the tenant's runs, newest first, optionally of one rule.
func (s *RetentionRuleRepository) ListRuns(ctx context.Context, tenantID uuid.UUID, ruleID *uuid.UUID, limit int) ([]RunTotals, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+runColumns+`
		WHERE x.tenant_id = $1 AND ($2::uuid IS NULL OR x.rule_id = $2)
		ORDER BY x.started_at DESC LIMIT $3`, tenantID, ruleID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RunTotals{}
	for rows.Next() {
		t, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetRun returns one run with what it did to each version (up to limit
// items, deletions and failures first).
func (s *RetentionRuleRepository) GetRun(ctx context.Context, tenantID, runID uuid.UUID, limit int) (*RunTotals, []RunItem, error) {
	t, err := scanRun(s.db.QueryRowContext(ctx, `SELECT `+runColumns+` WHERE x.tenant_id = $1 AND x.run_id = $2`, tenantID, runID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT artifact_id, repository_id, name, version, size, COALESCE(checksum, ''), outcome, reason
		FROM retention_run_items WHERE tenant_id = $1 AND run_id = $2
		ORDER BY CASE outcome WHEN 'failed' THEN 0 WHEN 'deleted' THEN 1 WHEN 'would_delete' THEN 2 ELSE 3 END, name, version
		LIMIT $3`, tenantID, runID, limit)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	items := []RunItem{}
	for rows.Next() {
		var it RunItem
		if err := rows.Scan(&it.ArtifactID, &it.RepositoryID, &it.Name, &it.Version, &it.Size, &it.Checksum, &it.Outcome, &it.Reason); err != nil {
			return nil, nil, err
		}
		items = append(items, it)
	}
	return &t, items, rows.Err()
}

// DueRule is an enabled rule whose daily run is due.
type DueRule struct {
	TenantID uuid.UUID
	RuleID   uuid.UUID
}

// DueRules lists enabled rules of every tenant that have not run in the
// last interval. Call it with a system-scoped context.
func (s *RetentionRuleRepository) DueRules(ctx context.Context, interval time.Duration) ([]DueRule, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT r.tenant_id, r.rule_id FROM retention_rules r JOIN tenants t ON t.tenant_id = r.tenant_id
		WHERE r.enabled AND COALESCE(t.status, 'active') = 'active'
		  AND (r.last_run_at IS NULL OR r.last_run_at < now() - make_interval(secs => $1))
		ORDER BY r.last_run_at NULLS FIRST LIMIT 200`, interval.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DueRule
	for rows.Next() {
		var d DueRule
		if err := rows.Scan(&d.TenantID, &d.RuleID); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ProtectionLabel describes a protection in words.
func ProtectionLabel(p string) string {
	switch p {
	case "legal_hold":
		return "under a legal hold"
	case "release":
		return "part of a product release"
	case "promoted_build":
		return "part of a build promoted to a lifecycle stage"
	}
	return p
}
