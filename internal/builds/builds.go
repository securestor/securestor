// Package builds records what each CI run produced and whether it passed.
//
// A build is one run of a pipeline: a name (the pipeline or component, for
// example "firmware-nightly"), a number unique within the name, a status
// (running, then passed, failed or cancelled) and the artifacts the run
// uploaded. A build reported with a CI token (see package ciauth) is
// verified: its commit, branch and run link come from the CI system's signed
// identity token, only that CI identity can change it, and only artifacts that
// identity uploaded can be linked to it. A build reported with an API key or
// a user session is unverified; it is shown, but a policy that requires a
// passing CI build does not accept it.
package builds

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Statuses.
const (
	StatusRunning   = "running"
	StatusPassed    = "passed"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
)

// MaxLink is the most artifacts linked in one request.
const MaxLink = 500

// Errors (the handler maps them to statuses).
var (
	ErrNotFound  = errors.New("build not found")
	ErrInvalid   = errors.New("invalid build")
	ErrConflict  = errors.New("conflict")
	ErrForbidden = errors.New("forbidden")
)

// Tests summarises a run's test results.
type Tests struct {
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Skipped int `json:"skipped"`
}

// Build is one CI run.
type Build struct {
	ID            uuid.UUID  `json:"id"`
	Name          string     `json:"name"`
	Number        string     `json:"number"`
	Version       string     `json:"version,omitempty"`
	Status        string     `json:"status"`
	Commit        string     `json:"commit,omitempty"`
	Ref           string     `json:"ref,omitempty"`
	RunURL        string     `json:"run_url,omitempty"`
	CIVerified    bool       `json:"ci_verified"`
	TrustPolicy   string     `json:"trust_policy,omitempty"`
	CIIssuer      string     `json:"ci_issuer,omitempty"`
	CISubject     string     `json:"ci_subject,omitempty"`
	Tests         *Tests     `json:"tests,omitempty"`
	CreatedBy     string     `json:"created_by,omitempty"`
	StartedAt     time.Time  `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
	ArtifactCount int        `json:"artifact_count"`
	// CIAttested lists the fields of a verified build that the CI identity
	// token carried (commit, ref, run_url); the others are as stated.
	CIAttested []string `json:"ci_attested,omitempty"`
	// Lifecycle the build follows, and the stages it has reached.
	LifecycleID *uuid.UUID `json:"lifecycle_id,omitempty"`
	Lifecycle   string     `json:"lifecycle,omitempty"`
	Stages      []string   `json:"stages,omitempty"`
	// internal
	trustPolicyID uuid.UUID
	createdByID   uuid.UUID
}

// Artifact is an artifact a build produced.
type Artifact struct {
	ID       uuid.UUID `json:"id"`
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	Type     string    `json:"type"`
	Checksum string    `json:"checksum"` // of the content the build produced
	// Replaced: other content was uploaded since, so the build cannot be promoted.
	Replaced     bool      `json:"replaced,omitempty"`
	RepositoryID uuid.UUID `json:"repository_id"`
	Repository   string    `json:"repository"`
	AddedAt      time.Time `json:"added_at"`
}

// Detail is a build with its artifacts.
type Detail struct {
	Build
	Artifacts []Artifact `json:"artifacts"`
	// HiddenArtifacts counts artifacts in repositories the caller cannot see.
	HiddenArtifacts int `json:"hidden_artifacts,omitempty"`
}

// Actor is who reports.
type Actor struct {
	UserID uuid.UUID
	Admin  bool
	// CI is set for requests made with a CI token.
	CI *CI
}

// CI is the verified CI identity of a request, and its run.
type CI struct {
	PolicyID   uuid.UUID
	ExchangeID uuid.UUID
	Issuer     string
	Subject    string
	Commit     string
	Ref        string
	RunURL     string
	// Attested names the fields above that came from the identity token.
	Attested []string
}

// StartInput starts a build.
type StartInput struct {
	Name    string `json:"name"`
	Number  string `json:"number"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Ref     string `json:"ref"`
	RunURL  string `json:"run_url"`
	// Lifecycle, by name or ID, makes the build a candidate for its stages.
	Lifecycle string `json:"lifecycle"`
}

// FinishInput ends a build.
type FinishInput struct {
	Status string `json:"status"`
	Tests  *Tests `json:"tests"`
}

var (
	namePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
	numberPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	commitPattern = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
)

func invalid(msg string) error { return fmt.Errorf("%w: %s", ErrInvalid, msg) }

// Validate checks a start request.
func (in StartInput) Validate() (StartInput, error) {
	in.Name, in.Number = strings.TrimSpace(in.Name), strings.TrimSpace(in.Number)
	in.Version, in.Commit = strings.TrimSpace(in.Version), strings.TrimSpace(in.Commit)
	in.Lifecycle = strings.TrimSpace(in.Lifecycle)
	in.Ref, in.RunURL = strings.TrimSpace(in.Ref), strings.TrimSpace(in.RunURL)
	switch {
	case !namePattern.MatchString(in.Name):
		return in, invalid("name must be 1 to 200 letters, digits, '.', '_', '/' or '-'")
	case !numberPattern.MatchString(in.Number):
		return in, invalid("number must be 1 to 64 letters, digits, '.', '_', '+' or '-'")
	case utf8.RuneCountInString(in.Version) > 100:
		return in, invalid("version is too long")
	case in.Commit != "" && !commitPattern.MatchString(in.Commit):
		return in, invalid("commit must be a hexadecimal commit hash")
	case utf8.RuneCountInString(in.Ref) > 255:
		return in, invalid("ref is too long")
	case in.RunURL != "" && !webURL(in.RunURL):
		return in, invalid("run_url must be an http or https URL")
	}
	return in, nil
}

func webURL(s string) bool {
	return len(s) <= 1000 && (strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")) && !strings.ContainsAny(s, " \t\r\n\"<>")
}

// Validate checks a finish request.
func (in FinishInput) Validate() error {
	switch in.Status {
	case StatusPassed, StatusFailed, StatusCancelled:
	default:
		return invalid("status must be passed, failed or cancelled")
	}
	if t := in.Tests; t != nil && (t.Passed < 0 || t.Failed < 0 || t.Skipped < 0) {
		return invalid("test counts cannot be negative")
	}
	return nil
}

// Store keeps builds. The caller's context must carry the tenant's database scope.
type Store struct {
	DB *sql.DB
}

// NewStore returns a Store.
func NewStore(db *sql.DB) *Store { return &Store{DB: db} }

const buildColumns = `
	b.build_id, b.name, b.number, COALESCE(b.version, ''), b.status, COALESCE(b.commit_sha, ''), COALESCE(b.ref, ''),
	COALESCE(b.run_url, ''), b.ci_verified, COALESCE(p.name, ''), COALESCE(b.trust_policy_id, '00000000-0000-0000-0000-000000000000'),
	COALESCE(b.ci_issuer, ''), COALESCE(b.ci_subject, ''), b.tests,
	COALESCE(u.username, ''), COALESCE(b.created_by, '00000000-0000-0000-0000-000000000000'),
	b.started_at, b.finished_at,
	(SELECT COUNT(*) FROM build_artifacts ba WHERE ba.build_id = b.build_id),
	b.ci_attested, b.lifecycle_id, COALESCE(l.name, ''),
	ARRAY(SELECT ls.name FROM build_stages bs JOIN lifecycle_stages ls ON ls.stage_id = bs.stage_id
		WHERE bs.build_id = b.build_id ORDER BY ls.position, ls.name)`

const buildFrom = ` FROM builds b
	LEFT JOIN ci_trust_policies p ON p.policy_id = b.trust_policy_id
	LEFT JOIN users u ON u.user_id = b.created_by
	LEFT JOIN lifecycles l ON l.lifecycle_id = b.lifecycle_id`

type scanner interface{ Scan(dest ...any) error }

func scanBuild(row scanner) (Build, error) {
	var b Build
	var tests []byte
	var finished sql.NullTime
	var lifecycle uuid.NullUUID
	err := row.Scan(&b.ID, &b.Name, &b.Number, &b.Version, &b.Status, &b.Commit, &b.Ref, &b.RunURL, &b.CIVerified,
		&b.TrustPolicy, &b.trustPolicyID, &b.CIIssuer, &b.CISubject, &tests, &b.CreatedBy, &b.createdByID,
		&b.StartedAt, &finished, &b.ArtifactCount,
		pq.Array(&b.CIAttested), &lifecycle, &b.Lifecycle, pq.Array(&b.Stages))
	if err != nil {
		return b, err
	}
	if lifecycle.Valid {
		b.LifecycleID = &lifecycle.UUID
	}
	if len(tests) > 0 {
		b.Tests = &Tests{}
		if err := json.Unmarshal(tests, b.Tests); err != nil {
			return b, err
		}
	}
	if finished.Valid {
		b.FinishedAt = &finished.Time
	}
	return b, nil
}

func (s *Store) get(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, tenantID, id uuid.UUID, lock bool) (Build, error) {
	query := `SELECT ` + buildColumns + buildFrom + ` WHERE b.tenant_id = $1 AND b.build_id = $2`
	if lock {
		query += ` FOR UPDATE OF b`
	}
	b, err := scanBuild(q.QueryRowContext(ctx, query, tenantID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return b, ErrNotFound
	}
	return b, err
}

// Get returns a build.
func (s *Store) Get(ctx context.Context, tenantID, id uuid.UUID) (Build, error) {
	return s.get(ctx, s.DB, tenantID, id, false)
}

// Start records a build, or returns the existing one when the same reporter
// starts the same name and number again (created is then false).
func (s *Store) Start(ctx context.Context, tenantID uuid.UUID, actor Actor, in StartInput) (b Build, created bool, err error) {
	in, err = in.Validate()
	if err != nil {
		return b, false, err
	}
	var lifecycle any
	if in.Lifecycle != "" {
		var id uuid.UUID
		err := s.DB.QueryRowContext(ctx, `SELECT lifecycle_id FROM lifecycles WHERE tenant_id = $1 AND (name = $2 OR lifecycle_id::text = $2)`,
			tenantID, in.Lifecycle).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return b, false, fmt.Errorf("%w: lifecycle %q does not exist", ErrInvalid, in.Lifecycle)
		}
		if err != nil {
			return b, false, err
		}
		lifecycle = id
	}
	verified := actor.CI != nil
	var policy, exchange, issuer, subject any
	attested := []string{}
	if verified {
		attested = append(attested, actor.CI.Attested...)
		// The CI system's own claims, not the request, say which run this is.
		if actor.CI.Commit != "" {
			in.Commit = actor.CI.Commit
		}
		if actor.CI.Ref != "" {
			in.Ref = actor.CI.Ref
		}
		if actor.CI.RunURL != "" {
			in.RunURL = actor.CI.RunURL
		}
		policy, exchange, issuer, subject = actor.CI.PolicyID, actor.CI.ExchangeID, actor.CI.Issuer, actor.CI.Subject
	}
	var id uuid.UUID
	err = s.DB.QueryRowContext(ctx, `
		INSERT INTO builds (tenant_id, name, number, version, commit_sha, ref, run_url, ci_verified,
			trust_policy_id, exchange_id, ci_issuer, ci_subject, created_by, lifecycle_id, ci_attested)
		VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), NULLIF($6, ''), NULLIF($7, ''), $8, $9, $10, $11, $12, $13, $14, $15)
		ON CONFLICT (tenant_id, name, number) DO NOTHING
		RETURNING build_id`,
		tenantID, in.Name, in.Number, in.Version, in.Commit, in.Ref, in.RunURL, verified,
		policy, exchange, issuer, subject, nullUUID(actor.UserID), lifecycle, pq.Array(attested)).Scan(&id)
	if err == nil {
		b, err = s.Get(ctx, tenantID, id)
		return b, true, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return b, false, err
	}
	// Already there: the same reporter may repeat the call (a retried CI step).
	err = s.DB.QueryRowContext(ctx, `SELECT build_id FROM builds WHERE tenant_id = $1 AND name = $2 AND number = $3`,
		tenantID, in.Name, in.Number).Scan(&id)
	if err != nil {
		return b, false, err
	}
	if b, err = s.Get(ctx, tenantID, id); err != nil {
		return b, false, err
	}
	if !sameReporter(b, actor) {
		return b, false, fmt.Errorf("%w: build %s #%s already exists", ErrConflict, in.Name, in.Number)
	}
	return b, false, nil
}

// sameReporter: a verified build belongs to its CI trust policy, an
// unverified one to the user who started it.
func sameReporter(b Build, a Actor) bool {
	if b.CIVerified {
		return a.CI != nil && a.CI.PolicyID == b.trustPolicyID && b.trustPolicyID != uuid.Nil
	}
	return a.CI == nil && a.UserID == b.createdByID && a.UserID != uuid.Nil
}

// mayChange: the reporter changes a build. Admins may cancel any running
// build, but cannot declare a verified build passed or failed.
func mayChange(b Build, a Actor, status string) bool {
	if sameReporter(b, a) {
		return true
	}
	if !a.Admin {
		return false
	}
	return !b.CIVerified || status == StatusCancelled
}

// Finish ends a running build. Repeating the same status is accepted; a
// finished build never changes status again.
func (s *Store) Finish(ctx context.Context, tenantID, id uuid.UUID, actor Actor, in FinishInput) (Build, error) {
	if err := in.Validate(); err != nil {
		return Build{}, err
	}
	var out Build
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		b, err := s.get(ctx, tx, tenantID, id, true)
		if err != nil {
			return err
		}
		if !mayChange(b, actor, in.Status) {
			if b.CIVerified {
				return fmt.Errorf("%w: only the CI pipeline that started this build can finish it", ErrForbidden)
			}
			return fmt.Errorf("%w: only whoever started this build, or an administrator, can finish it", ErrForbidden)
		}
		if b.Status != StatusRunning {
			if b.Status == in.Status {
				out = b
				return nil
			}
			return fmt.Errorf("%w: the build already finished as %s", ErrConflict, b.Status)
		}
		var tests any
		if in.Tests != nil {
			raw, _ := json.Marshal(in.Tests)
			tests = raw
		}
		if _, err := tx.ExecContext(ctx, `UPDATE builds SET status = $3, tests = COALESCE($4, tests), finished_at = now(), updated_at = now()
			WHERE tenant_id = $1 AND build_id = $2`, tenantID, id, in.Status, tests); err != nil {
			return err
		}
		out, err = s.get(ctx, tx, tenantID, id, false)
		return err
	})
	return out, err
}

// CheckRepo decides whether the caller may add an artifact of a repository
// to a build (write access, as for uploading).
type CheckRepo func(ctx context.Context, repositoryID uuid.UUID) error

// Link adds artifacts to a running build. For a verified build every
// artifact must have been uploaded by the build's CI identity.
func (s *Store) Link(ctx context.Context, tenantID, id uuid.UUID, actor Actor, artifactIDs []uuid.UUID, check CheckRepo) (int, error) {
	if len(artifactIDs) == 0 || len(artifactIDs) > MaxLink {
		return 0, invalid(fmt.Sprintf("give 1 to %d artifact_ids", MaxLink))
	}
	added := 0
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		b, err := s.get(ctx, tx, tenantID, id, true)
		if err != nil {
			return err
		}
		if !sameReporter(b, actor) {
			return fmt.Errorf("%w: only whoever started this build can add artifacts to it", ErrForbidden)
		}
		if b.Status != StatusRunning {
			return fmt.Errorf("%w: artifacts can only be added while the build is running", ErrConflict)
		}
		ids := make([]string, 0, len(artifactIDs))
		for _, a := range artifactIDs {
			ids = append(ids, a.String())
		}
		rows, err := tx.QueryContext(ctx, `SELECT artifact_id, repository_id, COALESCE(uploaded_by, '00000000-0000-0000-0000-000000000000')
			FROM artifacts WHERE tenant_id = $1 AND artifact_id::text = ANY($2)`, tenantID, pq.Array(ids))
		if err != nil {
			return err
		}
		type art struct{ id, repo, uploader uuid.UUID }
		var found []art
		for rows.Next() {
			var a art
			if err := rows.Scan(&a.id, &a.repo, &a.uploader); err != nil {
				rows.Close()
				return err
			}
			found = append(found, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(found) != len(uniq(ids)) {
			return fmt.Errorf("%w: some artifacts do not exist", ErrNotFound)
		}
		for _, a := range found {
			if b.CIVerified && a.uploader != actor.UserID {
				return fmt.Errorf("%w: a verified build can only contain artifacts its CI pipeline uploaded", ErrForbidden)
			}
			if check != nil {
				if err := check(ctx, a.repo); err != nil {
					return err
				}
			}
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO build_artifacts (build_id, artifact_id, tenant_id, added_by, checksum)
			SELECT $1, artifact_id, $2, $3, checksum FROM artifacts WHERE tenant_id = $2 AND artifact_id::text = ANY($4)
			ON CONFLICT (build_id, artifact_id) DO UPDATE SET checksum = EXCLUDED.checksum, added_by = EXCLUDED.added_by, added_at = now()
			WHERE build_artifacts.checksum IS DISTINCT FROM EXCLUDED.checksum`, id, tenantID, nullUUID(actor.UserID), pq.Array(uniq(ids)))
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		added = int(n)
		_, err = tx.ExecContext(ctx, `UPDATE builds SET updated_at = now() WHERE build_id = $1`, id)
		return err
	})
	return added, err
}

// Filter selects builds.
type Filter struct {
	Name      string
	Lifecycle *uuid.UUID
	Status    string
	Verified  *bool
	Limit     int
	Offset    int
}

// List returns builds, newest first, and the total.
func (s *Store) List(ctx context.Context, tenantID uuid.UUID, f Filter) ([]Build, int, error) {
	where := []string{"b.tenant_id = $1"}
	args := []any{tenantID}
	if f.Name != "" {
		args = append(args, f.Name)
		where = append(where, fmt.Sprintf("b.name = $%d", len(args)))
	}
	if f.Lifecycle != nil {
		args = append(args, *f.Lifecycle)
		where = append(where, fmt.Sprintf("b.lifecycle_id = $%d", len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		where = append(where, fmt.Sprintf("b.status = $%d", len(args)))
	}
	if f.Verified != nil {
		args = append(args, *f.Verified)
		where = append(where, fmt.Sprintf("b.ci_verified = $%d", len(args)))
	}
	cond := " WHERE " + strings.Join(where, " AND ")
	var total int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM builds b`+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := s.DB.QueryContext(ctx, `SELECT `+buildColumns+buildFrom+cond+
		fmt.Sprintf(` ORDER BY b.started_at DESC, b.build_id LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Build{}
	for rows.Next() {
		b, err := scanBuild(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, b)
	}
	return out, total, rows.Err()
}

// Names returns the tenant's build names, for filters.
func (s *Store) Names(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT name FROM builds WHERE tenant_id = $1 ORDER BY name LIMIT 500`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// Detail returns a build with the artifacts the caller may see.
func (s *Store) Detail(ctx context.Context, tenantID, id uuid.UUID, hidden map[uuid.UUID]bool) (Detail, error) {
	b, err := s.Get(ctx, tenantID, id)
	if err != nil {
		return Detail{}, err
	}
	d := Detail{Build: b, Artifacts: []Artifact{}}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT a.artifact_id, a.name, a.version, a.type, COALESCE(ba.checksum, a.checksum),
		       ba.checksum IS DISTINCT FROM a.checksum, a.repository_id, COALESCE(r.name, ''), ba.added_at
		FROM build_artifacts ba
		JOIN artifacts a ON a.artifact_id = ba.artifact_id
		LEFT JOIN repositories r ON r.repository_id = a.repository_id
		WHERE ba.tenant_id = $1 AND ba.build_id = $2
		ORDER BY a.name, a.version`, tenantID, id)
	if err != nil {
		return Detail{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var a Artifact
		if err := rows.Scan(&a.ID, &a.Name, &a.Version, &a.Type, &a.Checksum, &a.Replaced, &a.RepositoryID, &a.Repository, &a.AddedAt); err != nil {
			return Detail{}, err
		}
		if hidden[a.RepositoryID] {
			d.HiddenArtifacts++
			continue
		}
		d.Artifacts = append(d.Artifacts, a)
	}
	return d, rows.Err()
}

// ForArtifact returns the builds that produced an artifact, best evidence first.
func (s *Store) ForArtifact(ctx context.Context, tenantID, artifactID uuid.UUID, limit int) ([]Build, error) {
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT `+buildColumns+buildFrom+`
		JOIN build_artifacts x ON x.build_id = b.build_id
		WHERE b.tenant_id = $1 AND x.artifact_id = $2
		ORDER BY (b.status = 'passed' AND b.ci_verified) DESC, (b.status = 'passed') DESC,
		         (b.status = 'running') DESC, b.started_at DESC
		LIMIT $3`, tenantID, artifactID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Build{}
	for rows.Next() {
		b, err := scanBuild(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func uniq(ids []string) []string {
	seen := map[string]bool{}
	out := ids[:0:0]
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func nullUUID(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id
}

func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
