// Package auditchain signs and verifies the tamper-evident audit log.
//
// The database chains every audit_logs row to the one before it (see
// internal/database/audit_chain.go), so changing, removing or reordering a row
// is detected by recomputing the chain. A database superuser could still
// rebuild the whole chain after editing it. Checkpoints close that gap: this
// package periodically signs each tenant's chain head (sequence number and
// hash) with an Ed25519 key held by the application, not the database. A
// rebuilt chain no longer matches the checkpoints signed before the edit, and
// a forged checkpoint needs the private key.
//
// Export the public key (GET /api/v1/audit/integrity/public-key) and keep it
// outside SecureStor so an auditor can check checkpoints independently.
package auditchain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Signer holds the checkpoint signing key.
type Signer struct {
	priv  ed25519.PrivateKey
	keyID string
}

// NewSigner wraps an Ed25519 private key.
func NewSigner(priv ed25519.PrivateKey) *Signer {
	return &Signer{priv: priv, keyID: KeyID(priv.Public().(ed25519.PublicKey))}
}

// KeyID names a public key: the first 16 hex digits of its SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// PublicKey returns the verification key.
func (s *Signer) PublicKey() ed25519.PublicKey { return s.priv.Public().(ed25519.PublicKey) }

// KeyID returns the ID recorded on checkpoints this signer makes.
func (s *Signer) KeyID() string { return s.keyID }

// Sign signs msg with the audit key. Other signed documents (such as the
// compliance evidence manifest, a JSON object) cannot be mistaken for a
// checkpoint, whose message starts with "securestor-audit-checkpoint-v1".
func (s *Signer) Sign(msg []byte) []byte { return ed25519.Sign(s.priv, msg) }

// SignerFromEnv loads the signing key. AUDIT_CHAIN_SIGNING_KEY holds a
// base64 Ed25519 seed (32 bytes), for keys injected from a secret store.
// Otherwise the key is read from AUDIT_CHAIN_KEY_FILE (default
// <storagePath>/keys/audit-chain-ed25519.key) and created there, mode 0600,
// on first start. created reports that a new key was generated.
func SignerFromEnv(lookup func(key, fallback string) string, storagePath string) (s *Signer, created bool, err error) {
	if v := strings.TrimSpace(lookup("AUDIT_CHAIN_SIGNING_KEY", "")); v != "" {
		seed, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, false, errors.New("AUDIT_CHAIN_SIGNING_KEY must be a base64-encoded 32-byte Ed25519 seed")
		}
		return NewSigner(ed25519.NewKeyFromSeed(seed)), false, nil
	}
	path := lookup("AUDIT_CHAIN_KEY_FILE", filepath.Join(storagePath, "keys", "audit-chain-ed25519.key"))
	return LoadOrCreateKeyFile(path)
}

// LoadOrCreateKeyFile reads a base64 Ed25519 seed from path, creating the
// file with a new key if it does not exist.
func LoadOrCreateKeyFile(path string) (*Signer, bool, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, false, fmt.Errorf("audit chain key file %s: not a base64 32-byte Ed25519 seed", path)
		}
		return NewSigner(ed25519.NewKeyFromSeed(seed)), false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("read audit chain key: %w", err)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, fmt.Errorf("create audit chain key dir: %w", err)
	}
	// O_EXCL: two instances starting together must not overwrite each other's key.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return LoadOrCreateKeyFile(path)
	}
	if err != nil {
		return nil, false, fmt.Errorf("create audit chain key: %w", err)
	}
	_, werr := f.WriteString(base64.StdEncoding.EncodeToString(seed) + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return nil, false, fmt.Errorf("write audit chain key: %w", werr)
	}
	return NewSigner(ed25519.NewKeyFromSeed(seed)), true, nil
}

// ParsePublicKeys parses a comma-separated list of base64 Ed25519 public
// keys (AUDIT_CHAIN_TRUSTED_KEYS: keys from before a rotation).
func ParsePublicKeys(list string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(item)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("trusted audit chain key %q is not a base64 32-byte Ed25519 public key", item)
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	return keys, nil
}

// Checkpoint is a signed statement that a tenant's audit chain had the given
// head at a point in time.
type Checkpoint struct {
	TenantID  uuid.UUID `json:"tenant_id"`
	Seq       int64     `json:"seq"`
	EntryHash []byte    `json:"entry_hash"`
	CreatedAt time.Time `json:"created_at"`
	KeyID     string    `json:"key_id"`
	Signature []byte    `json:"signature"`
}

// Message is the exact byte string a checkpoint signature covers.
func (c Checkpoint) Message() []byte {
	return []byte(fmt.Sprintf("securestor-audit-checkpoint-v1\ntenant:%s\nseq:%d\nhash:%x\ntime:%s\n",
		c.TenantID, c.Seq, c.EntryHash, c.CreatedAt.UTC().Format(time.RFC3339Nano)))
}

// Service makes and checks checkpoints.
type Service struct {
	db      *sql.DB
	signer  *Signer
	trusted map[string]ed25519.PublicKey
	now     func() time.Time
	anchor  Anchor
	// onCheckpoint, if set, receives every new checkpoint (for example to
	// forward it to a SIEM, alongside the anchor)
	onCheckpoint func(Checkpoint)
}

// SetAnchor keeps a copy of every new checkpoint outside the database and
// makes Verify compare the database against it (detects deleted entries).
func (s *Service) SetAnchor(a Anchor) { s.anchor = a }

// OnCheckpoint registers a callback for every new checkpoint.
func (s *Service) OnCheckpoint(fn func(Checkpoint)) { s.onCheckpoint = fn }

// NewService creates a Service. Checkpoints signed by the signer's key or any
// of the extra trusted keys verify.
func NewService(db *sql.DB, signer *Signer, extraTrusted ...ed25519.PublicKey) *Service {
	trusted := map[string]ed25519.PublicKey{signer.KeyID(): signer.PublicKey()}
	for _, k := range extraTrusted {
		trusted[KeyID(k)] = k
	}
	return &Service{db: db, signer: signer, trusted: trusted, now: time.Now}
}

// Signer returns the checkpoint signer.
func (s *Service) Signer() *Signer { return s.signer }

// ErrChainBroken is returned when a checkpoint is refused because the chain
// does not verify: signing it would vouch for tampered records.
var ErrChainBroken = errors.New("audit chain does not verify")

// TenantError is an integrity failure of one tenant's log. It reads and
// unwraps like the error it carries.
type TenantError struct {
	TenantID uuid.UUID
	Err      error
}

func (e *TenantError) Error() string { return e.Err.Error() }
func (e *TenantError) Unwrap() error { return e.Err }

// withPlatformTx runs fn in a transaction that may see every tenant's rows.
func (s *Service) withPlatformTx(ctx context.Context, readOnly bool, fn func(tx *sql.Tx) error) error {
	// Reads use one snapshot. Writes lock the chain head first, which holds
	// back new entries for the tenant, so read committed sees a fixed chain.
	opts := &sql.TxOptions{ReadOnly: readOnly}
	if readOnly {
		opts.Isolation = sql.LevelRepeatableRead
	}
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // after Commit this is a no-op
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.bypass_rls', 'on', true)`); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type chainResult struct {
	checked   int64
	lastSeq   int64
	lastHash  []byte
	brokenSeq sql.NullInt64
	problem   sql.NullString
}

func verifyChain(ctx context.Context, tx *sql.Tx, tenant uuid.UUID, from int64) (chainResult, error) {
	var r chainResult
	err := tx.QueryRowContext(ctx, `SELECT checked, last_seq, last_hash, broken_seq, problem FROM audit_chain_verify($1, $2)`,
		tenant, from).Scan(&r.checked, &r.lastSeq, &r.lastHash, &r.brokenSeq, &r.problem)
	return r, err
}

// Checkpoint signs the tenant's current chain head. It first re-verifies the
// entries since the last checkpoint (and that the checkpointed entry is
// unchanged) and refuses with ErrChainBroken if they do not verify. It
// returns nil, nil when the tenant has no new entries since its last
// checkpoint.
func (s *Service) Checkpoint(ctx context.Context, tenant uuid.UUID) (*Checkpoint, error) {
	var out *Checkpoint
	err := s.withPlatformTx(ctx, false, func(tx *sql.Tx) error {
		var headSeq int64
		var headHash []byte
		// Lock the head so the checkpoint matches a definite state of the chain.
		err := tx.QueryRowContext(ctx, `SELECT seq, entry_hash FROM audit_chain_heads WHERE tenant_id = $1 FOR UPDATE`,
			tenant).Scan(&headSeq, &headHash)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && headSeq == 0) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read chain head: %w", err)
		}

		from := int64(1)
		last, err := s.lastCheckpoint(ctx, tx, tenant)
		if err != nil {
			return err
		}
		if last != nil {
			if last.Seq == headSeq {
				return nil
			}
			if problem := s.checkCheckpoint(ctx, tx, *last); problem != "" {
				return fmt.Errorf("%w: checkpoint at entry %d: %s", ErrChainBroken, last.Seq, problem)
			}
			from = last.Seq + 1
		}
		res, err := verifyChain(ctx, tx, tenant, from)
		if err != nil {
			return fmt.Errorf("verify chain: %w", err)
		}
		if res.problem.Valid {
			return fmt.Errorf("%w: entry %d: %s", ErrChainBroken, res.brokenSeq.Int64, res.problem.String)
		}
		if res.lastSeq != headSeq || !bytes.Equal(res.lastHash, headHash) {
			return fmt.Errorf("%w: chain head does not match its entries", ErrChainBroken)
		}

		cp := Checkpoint{TenantID: tenant, Seq: headSeq, EntryHash: headHash,
			CreatedAt: s.now().UTC().Truncate(time.Microsecond), KeyID: s.signer.KeyID()}
		cp.Signature = ed25519.Sign(s.signer.priv, cp.Message())
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_chain_checkpoints
			(tenant_id, seq, entry_hash, created_at, key_id, signature) VALUES ($1, $2, $3, $4, $5, $6)`,
			cp.TenantID, cp.Seq, cp.EntryHash, cp.CreatedAt, cp.KeyID, cp.Signature); err != nil {
			return fmt.Errorf("store checkpoint: %w", err)
		}
		out = &cp
		return nil
	})
	if err == nil && out != nil {
		// After commit: an anchored checkpoint always exists in the database too
		if s.anchor != nil {
			if aerr := s.anchor.Record(*out); aerr != nil {
				return out, fmt.Errorf("checkpoint %d stored but not anchored: %w", out.Seq, aerr)
			}
		}
		if s.onCheckpoint != nil {
			s.onCheckpoint(*out)
		}
	}
	return out, err
}

// CheckpointAll checkpoints every tenant with new audit entries. A tenant
// whose chain does not verify is reported in errs and skipped.
func (s *Service) CheckpointAll(ctx context.Context) (made int, errs []error) {
	var tenants []uuid.UUID
	err := s.withPlatformTx(ctx, true, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT h.tenant_id FROM audit_chain_heads h
			WHERE h.seq > COALESCE((SELECT max(c.seq) FROM audit_chain_checkpoints c WHERE c.tenant_id = h.tenant_id), 0)`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			tenants = append(tenants, id)
		}
		return rows.Err()
	})
	if err != nil {
		return 0, []error{fmt.Errorf("list tenants to checkpoint: %w", err)}
	}
	for _, id := range tenants {
		cp, err := s.Checkpoint(ctx, id)
		if err != nil {
			errs = append(errs, fmt.Errorf("tenant %s: %w", id, err))
			continue
		}
		if cp != nil {
			made++
		}
	}
	return made, errs
}

func (s *Service) lastCheckpoint(ctx context.Context, tx *sql.Tx, tenant uuid.UUID) (*Checkpoint, error) {
	cp := Checkpoint{TenantID: tenant}
	err := tx.QueryRowContext(ctx, `SELECT seq, entry_hash, created_at, key_id, signature FROM audit_chain_checkpoints
		WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1`, tenant).
		Scan(&cp.Seq, &cp.EntryHash, &cp.CreatedAt, &cp.KeyID, &cp.Signature)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read last checkpoint: %w", err)
	}
	return &cp, nil
}

// checkCheckpoint returns "" when the checkpoint's signature verifies and the
// entry it names still has the signed hash, else what is wrong.
func (s *Service) checkCheckpoint(ctx context.Context, tx *sql.Tx, cp Checkpoint) string {
	if problem := s.VerifySignature(cp); problem != "" {
		return problem
	}
	var hash []byte
	err := tx.QueryRowContext(ctx, `SELECT entry_hash FROM audit_logs WHERE tenant_id = $1 AND chain_seq = $2`,
		cp.TenantID, cp.Seq).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "the checkpointed entry is missing"
	}
	if err != nil {
		return "could not read the checkpointed entry: " + err.Error()
	}
	if !bytes.Equal(hash, cp.EntryHash) {
		return "the checkpointed entry no longer has the signed hash (chain rewritten)"
	}
	return ""
}

// compareAnchor reports checkpoints the anchor holds but the database lost,
// and a chain head behind the newest anchored checkpoint: both mean entries
// were deleted from the end of the log.
func (s *Service) compareAnchor(rep *Report, tenant uuid.UUID, inDB []Checkpoint) {
	anchored, err := s.anchor.Load(tenant)
	if err != nil {
		rep.Problems = append(rep.Problems, "could not read the checkpoint anchor: "+err.Error())
		return
	}
	rep.AnchoredCheckpoints = len(anchored)
	have := make(map[int64][]byte, len(inDB))
	for _, cp := range inDB {
		have[cp.Seq] = cp.EntryHash
	}
	for _, cp := range anchored {
		if problem := s.VerifySignature(cp); problem != "" {
			rep.Problems = append(rep.Problems, fmt.Sprintf("anchored checkpoint at entry %d: %s", cp.Seq, problem))
			continue
		}
		hash, ok := have[cp.Seq]
		switch {
		case !ok:
			rep.Problems = append(rep.Problems, fmt.Sprintf(
				"checkpoint at entry %d (%s) is in the anchor but missing from the database (log truncated or rewritten)",
				cp.Seq, cp.CreatedAt.UTC().Format(time.RFC3339)))
		case !bytes.Equal(hash, cp.EntryHash):
			rep.Problems = append(rep.Problems, fmt.Sprintf(
				"checkpoint at entry %d differs from the anchored copy (chain rewritten)", cp.Seq))
		}
		if cp.Seq > rep.HeadSeq {
			rep.Problems = append(rep.Problems, fmt.Sprintf(
				"the log ends at entry %d but entry %d was checkpointed: %d newest entries were deleted",
				rep.HeadSeq, cp.Seq, cp.Seq-rep.HeadSeq))
			if rep.BrokenAtSeq == 0 || rep.HeadSeq+1 < rep.BrokenAtSeq {
				rep.BrokenAtSeq = rep.HeadSeq + 1
			}
		}
	}
}

// CheckTails is a cheap scheduled check for a truncated or rewritten log:
// for every tenant's newest anchored checkpoint, the database must still hold
// that entry with the signed hash. It returns one error per tenant that fails.
// Deleted tenants (no chain head left) are skipped.
func (s *Service) CheckTails(ctx context.Context) []error {
	fa, ok := s.anchor.(*FileAnchor)
	if !ok || fa == nil {
		return nil
	}
	latest, err := fa.latestAnchored()
	if err != nil {
		return []error{fmt.Errorf("read checkpoint anchor: %w", err)}
	}
	var errs []error
	_ = s.withPlatformTx(ctx, true, func(tx *sql.Tx) error {
		for tenant, cp := range latest {
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM tenants WHERE tenant_id = $1)`, tenant).Scan(&exists); err != nil {
				errs = append(errs, err)
				continue
			}
			if !exists {
				continue
			}
			if problem := s.checkCheckpoint(ctx, tx, cp); problem != "" {
				errs = append(errs, &TenantError{TenantID: tenant, Err: fmt.Errorf("%w: tenant %s, anchored checkpoint at entry %d: %s",
					ErrChainBroken, tenant, cp.Seq, problem)})
			}
		}
		return nil
	})
	return errs
}

// VerifySignature returns "" when cp is signed by a trusted key.
func (s *Service) VerifySignature(cp Checkpoint) string {
	pub, ok := s.trusted[cp.KeyID]
	if !ok {
		return "signed by unknown key " + cp.KeyID
	}
	if !ed25519.Verify(pub, cp.Message(), cp.Signature) {
		return "signature does not verify"
	}
	return ""
}

// Report is the result of verifying one tenant's audit log.
type Report struct {
	TenantID           uuid.UUID  `json:"tenant_id"`
	Intact             bool       `json:"intact"`
	EntriesChecked     int64      `json:"entries_checked"`
	HeadSeq            int64      `json:"head_seq"`
	HeadHash           string     `json:"head_hash,omitempty"`
	BrokenAtSeq        int64      `json:"broken_at_seq,omitempty"`
	Problems           []string   `json:"problems,omitempty"`
	CheckpointsChecked int        `json:"checkpoints_checked"`
	LastCheckpointSeq  int64      `json:"last_checkpoint_seq,omitempty"`
	LastCheckpointAt   *time.Time `json:"last_checkpoint_at,omitempty"`
	UncheckpointedTail int64      `json:"entries_after_last_checkpoint"`
	// AnchoredCheckpoints counts checkpoints found in the external anchor
	AnchoredCheckpoints int       `json:"anchored_checkpoints"`
	VerifiedAt          time.Time `json:"verified_at"`
}

// Verify recomputes the tenant's whole chain and checks every checkpoint.
func (s *Service) Verify(ctx context.Context, tenant uuid.UUID) (*Report, error) {
	rep := &Report{TenantID: tenant, VerifiedAt: s.now().UTC()}
	err := s.withPlatformTx(ctx, true, func(tx *sql.Tx) error {
		res, err := verifyChain(ctx, tx, tenant, 1)
		if err != nil {
			return fmt.Errorf("verify chain: %w", err)
		}
		rep.EntriesChecked = res.checked
		rep.HeadSeq = res.lastSeq
		rep.HeadHash = hex.EncodeToString(res.lastHash)
		if res.problem.Valid {
			rep.BrokenAtSeq = res.brokenSeq.Int64
			rep.Problems = append(rep.Problems, fmt.Sprintf("entry %d: %s", res.brokenSeq.Int64, res.problem.String))
		}

		rows, err := tx.QueryContext(ctx, `SELECT seq, entry_hash, created_at, key_id, signature
			FROM audit_chain_checkpoints WHERE tenant_id = $1 ORDER BY seq`, tenant)
		if err != nil {
			return fmt.Errorf("read checkpoints: %w", err)
		}
		var cps []Checkpoint
		for rows.Next() {
			cp := Checkpoint{TenantID: tenant}
			if err := rows.Scan(&cp.Seq, &cp.EntryHash, &cp.CreatedAt, &cp.KeyID, &cp.Signature); err != nil {
				rows.Close()
				return err
			}
			cps = append(cps, cp)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, cp := range cps {
			rep.CheckpointsChecked++
			if problem := s.checkCheckpoint(ctx, tx, cp); problem != "" {
				rep.Problems = append(rep.Problems, fmt.Sprintf("checkpoint at entry %d (%s): %s",
					cp.Seq, cp.CreatedAt.UTC().Format(time.RFC3339), problem))
				if rep.BrokenAtSeq == 0 || cp.Seq < rep.BrokenAtSeq {
					rep.BrokenAtSeq = cp.Seq
				}
			}
		}
		if n := len(cps); n > 0 {
			last := cps[n-1]
			at := last.CreatedAt.UTC()
			rep.LastCheckpointSeq = last.Seq
			rep.LastCheckpointAt = &at
		}
		if s.anchor != nil {
			s.compareAnchor(rep, tenant, cps)
		}
		rep.UncheckpointedTail = rep.HeadSeq - rep.LastCheckpointSeq
		if rep.UncheckpointedTail < 0 {
			rep.UncheckpointedTail = 0
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	rep.Intact = len(rep.Problems) == 0
	return rep, nil
}
