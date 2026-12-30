package registry

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/virtualrepo"
)

// Dedicated, distinct from the monitoring, bootstrap and migration locks.
const referrerBackfillLockKey int64 = 0x5EC0_0030

// ReferrerBackfill describes a scan, not proof that every legacy referrer is
// recoverable. The referrers API must remain off until coverage is confirmed.
type ReferrerBackfill struct {
	State                                                                                                           string
	Recorded, AlreadySet, NoRecord, NoSubject, TagMismatch, DigestMismatch, Conflict, Unreadable, SkippedConcurrent int
	// ReadErrors counts the unreadable manifests that a later scan may be able
	// to read: the storage or the key service did not answer.
	ReadErrors int
}

type fallbackRecord struct {
	id, tenant, repo                                              uuid.UUID
	name, version, checksum, storageID, repositoryType, remoteURL string
}

type subjectRecord struct {
	id                 uuid.UUID
	storageID, subject string
	hasSubject         bool
}

var (
	errReferrerDigestMismatch = errors.New("stored manifest digest does not match record")
	errReferrerInvalid        = errors.New("stored manifest is not valid")
)

// BackfillReferrerSubjects records the subjects of older native Docker
// manifests listed by fallback tags. It does not enable the referrers API.
// Updates are guarded and idempotent, so replaying the scan is harmless.
func (s *Service) BackfillReferrerSubjects(ctx context.Context) (out ReferrerBackfill, err error) {
	out.State = "incomplete"
	defer func() {
		fields := []any{"component", "registry", "state", out.State,
			"recorded", out.Recorded, "already_set", out.AlreadySet,
			"no_record", out.NoRecord, "no_subject", out.NoSubject,
			"tag_mismatch", out.TagMismatch, "digest_mismatch", out.DigestMismatch,
			"conflict", out.Conflict, "unreadable", out.Unreadable, "read_errors", out.ReadErrors,
			"skipped_concurrent", out.SkippedConcurrent}
		if out.State == "finished_with_warnings" || err != nil {
			slog.WarnContext(ctx, "referrer subject backfill finished", fields...)
		} else {
			slog.InfoContext(ctx, "referrer subject backfill finished", fields...)
		}
	}()
	b, ok := s.sqlBackend()
	if !ok {
		return out, errNoSQLBackend
	}
	conn, err := b.DB.Conn(ctx)
	if err != nil {
		return out, err
	}
	defer conn.Close()
	var got bool
	if err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", referrerBackfillLockKey).Scan(&got); err != nil {
		return out, err
	}
	if !got {
		out.State = "not_run_lock_busy"
		return out, nil
	}
	// All direct backfill queries use the lock-owning connection. If it
	// fails, stop instead of continuing on another pooled connection.
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		var unlocked bool
		if unlockErr := conn.QueryRowContext(unlockCtx, "SELECT pg_advisory_unlock($1)", referrerBackfillLockKey).Scan(&unlocked); unlockErr != nil || !unlocked {
			// Do not return a possibly still locked session to the pool.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			if err == nil {
				if unlockErr != nil {
					err = fmt.Errorf("release referrer backfill lock: %w", unlockErr)
				} else {
					err = errors.New("referrer backfill lock was not held at release")
				}
			}
			out.State = "incomplete"
		}
	}()
	const batch = 200
	after := uuid.Nil
	for {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		rows, err := conn.QueryContext(ctx, `SELECT a.artifact_id, a.tenant_id, a.repository_id, a.name, a.version, a.checksum,
			COALESCE(a.metadata->>'storage_id', ''), COALESCE(r.settings->>'repository_type', ''), COALESCE(r.remote_url, '')
			FROM artifacts a JOIN repositories r ON r.repository_id = a.repository_id AND r.tenant_id = a.tenant_id
			WHERE a.type = 'docker' AND a.metadata->>'registry' = 'native'
			  AND a.metadata->>'artifact_type' = 'manifest' AND a.version ~ '^sha256-[0-9a-f]{64}$'
			  AND a.artifact_id > $1 ORDER BY a.artifact_id LIMIT $2`, after, batch)
		if err != nil {
			return out, err
		}
		var items []fallbackRecord
		for rows.Next() {
			var it fallbackRecord
			if err := rows.Scan(&it.id, &it.tenant, &it.repo, &it.name, &it.version, &it.checksum,
				&it.storageID, &it.repositoryType, &it.remoteURL); err != nil {
				rows.Close()
				return out, err
			}
			items = append(items, it)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
		for _, it := range items {
			after = it.id
			repo := &models.Repository{ID: it.repo, TenantID: it.tenant, RepositoryType: it.repositoryType, RemoteURL: it.remoteURL}
			if IsRemote(repo) || virtualrepo.IsVirtual(repo) {
				continue
			}
			if err := s.backfillFallbackIndex(ctx, conn, repo, it, &out); err != nil {
				return out, err
			}
		}
		if len(items) < batch {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	out.State = "scan_finished"
	if out.Unreadable != 0 || out.DigestMismatch != 0 || out.Conflict != 0 {
		out.State = "finished_with_warnings"
	}
	return out, nil
}

func (s *Service) backfillManifest(ctx context.Context, repo *models.Repository, digest string) (manifestDoc, error) {
	var m manifestDoc
	if !digestRe.MatchString(digest) {
		return m, errReferrerDigestMismatch
	}
	b, err := s.openBlob(ctx, repo, manifestID(digest))
	if err != nil {
		return m, err
	}
	defer b.Close()
	body, err := readLimited(b.Reader(), maxManifestBytes)
	if err != nil {
		return m, err
	}
	if sha256Digest(body) != digest {
		return m, errReferrerDigestMismatch
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return m, fmt.Errorf("%w: %w", errReferrerInvalid, err)
	}
	if m.SchemaVersion != 2 {
		return m, fmt.Errorf("%w: not schema version 2", errReferrerInvalid)
	}
	return m, nil
}

func (out *ReferrerBackfill) recordReadFailure(ctx context.Context, id uuid.UUID, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, errReferrerDigestMismatch) {
		out.DigestMismatch++
	} else {
		out.Unreadable++
		if !errors.Is(err, ErrNotFound) && !errors.Is(err, errReferrerInvalid) && !errors.Is(err, errTooLarge) {
			out.ReadErrors++
		}
	}
	slog.WarnContext(ctx, "referrer manifest could not be verified", "component", "registry", "artifact_id", id, "error", err)
	return nil
}

func (s *Service) backfillFallbackIndex(ctx context.Context, conn *sql.Conn, repo *models.Repository, it fallbackRecord, out *ReferrerBackfill) error {
	if it.storageID != manifestID(it.checksum) {
		return out.recordReadFailure(ctx, it.id, errReferrerDigestMismatch)
	}
	idx, err := s.backfillManifest(ctx, repo, it.checksum)
	if err != nil {
		return out.recordReadFailure(ctx, it.id, err)
	}
	if idx.Manifests == nil || (idx.MediaType != "" && !isIndex(idx.MediaType)) {
		slog.DebugContext(ctx, "fallback-shaped tag does not name an index", "component", "registry", "artifact_id", it.id)
		return nil
	}
	seen := make(map[string]bool)
	tagSubject := "sha256:" + strings.TrimPrefix(it.version, "sha256-")
	for _, child := range idx.Manifests {
		if err := ctx.Err(); err != nil {
			return err
		}
		if seen[child.Digest] {
			continue
		}
		seen[child.Digest] = true
		if !digestRe.MatchString(child.Digest) {
			if err := out.recordReadFailure(ctx, it.id, errReferrerDigestMismatch); err != nil {
				return err
			}
			continue
		}
		rows, err := conn.QueryContext(ctx, `SELECT artifact_id, COALESCE(metadata->>'storage_id', ''),
			COALESCE(metadata->>'subject_digest', ''), metadata ? 'subject_digest'
			FROM artifacts WHERE tenant_id = $1 AND repository_id = $2 AND name = $3 AND checksum = $4
			  AND type = 'docker' AND metadata->>'registry' = 'native' ORDER BY artifact_id`,
			it.tenant, it.repo, it.name, child.Digest)
		if err != nil {
			return err
		}
		var records []subjectRecord
		for rows.Next() {
			var r subjectRecord
			if err := rows.Scan(&r.id, &r.storageID, &r.subject, &r.hasSubject); err != nil {
				rows.Close()
				return err
			}
			records = append(records, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(records) == 0 {
			out.NoRecord++
			continue
		}
		m, err := s.backfillManifest(ctx, repo, child.Digest)
		if err != nil {
			if err := out.recordReadFailure(ctx, records[0].id, err); err != nil {
				return err
			}
			continue
		}
		if m.Subject == nil || !digestRe.MatchString(m.Subject.Digest) {
			out.NoSubject++
			continue
		}
		subject := m.Subject.Digest
		if subject != tagSubject {
			out.TagMismatch++
			slog.WarnContext(ctx, "fallback tag and manifest subject differ", "component", "registry", "artifact_id", it.id, "manifest_digest", child.Digest)
		}
		for _, r := range records {
			if r.storageID != manifestID(child.Digest) {
				if err := out.recordReadFailure(ctx, r.id, errReferrerDigestMismatch); err != nil {
					return err
				}
				continue
			}
			if r.hasSubject {
				if r.subject == subject {
					out.AlreadySet++
				} else {
					out.Conflict++
					slog.WarnContext(ctx, "referrer subject conflicts with recorded subject", "component", "registry", "artifact_id", r.id, "recorded_subject", r.subject, "actual_subject", subject)
				}
				continue
			}
			// Recheck both record identities and the verified fallback tag.
			// Do not replace an entire metadata object or an existing subject.
			result, err := conn.ExecContext(ctx, `UPDATE artifacts a SET metadata = a.metadata || jsonb_build_object('subject_digest', $2::text)
				WHERE a.artifact_id = $1 AND a.checksum = $3 AND NOT a.metadata ? 'subject_digest'
				  AND a.tenant_id = $4 AND a.repository_id = $5 AND a.name = $6
				  AND a.type = 'docker' AND a.metadata->>'registry' = 'native' AND a.metadata->>'storage_id' = $7
				  AND EXISTS (SELECT 1 FROM artifacts idx WHERE idx.artifact_id = $8
					AND idx.tenant_id = $4 AND idx.repository_id = $5 AND idx.name = $6
					AND idx.version = $9 AND idx.checksum = $10 AND idx.metadata->>'registry' = 'native' AND idx.type = 'docker' AND idx.metadata->>'artifact_type' = 'manifest'
					AND idx.metadata->>'storage_id' = $11)`,
				r.id, subject, child.Digest, it.tenant, it.repo, it.name, r.storageID, it.id, it.version, it.checksum, it.storageID)
			if err != nil {
				return err
			}
			n, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if n == 1 {
				out.Recorded++
			} else {
				out.SkippedConcurrent++
			}
		}
	}
	return nil
}
