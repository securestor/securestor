package tenantpolicy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/database"
)

var (
	ErrTenantNotFound  = errors.New("tenant not found")
	ErrHistoryNotFound = errors.New("settings history entry not found")
	ErrAPIKeysDisabled = errors.New("API keys are turned off for this organization")
	ErrAPIKeyLifetime  = errors.New("API key lifetime exceeds the organization's limit")
)

// ConflictError means the settings changed since the caller read them.
type ConflictError struct{ Current int64 }

func (e *ConflictError) Error() string { return "settings were changed by someone else" }

// InvalidError lists why a change was refused.
type InvalidError struct{ Messages []string }

func (e *InvalidError) Error() string { return strings.Join(e.Messages, "; ") }

// Document is a tenant's settings as the API returns them.
type Document struct {
	TenantID  uuid.UUID              `json:"tenant_id"`
	Version   int64                  `json:"version"`
	UpdatedAt time.Time              `json:"updated_at"`
	Values    map[string]interface{} `json:"values"`
	// Overridden lists the keys set explicitly; the others hold their default.
	Overridden []string `json:"overridden"`
}

// ValueChange is one setting's change.
type ValueChange struct {
	Key string      `json:"key"`
	Old interface{} `json:"old"`
	New interface{} `json:"new"`
}

// HistoryEntry is one recorded change.
type HistoryEntry struct {
	ID         int64         `json:"id"`
	Version    *int64        `json:"version,omitempty"`
	ChangeType string        `json:"change_type"`
	ChangedBy  *uuid.UUID    `json:"changed_by,omitempty"`
	ActorName  string        `json:"changed_by_name,omitempty"`
	Changes    []ValueChange `json:"changes"`
	Reason     string        `json:"reason,omitempty"`
	CreatedAt  time.Time     `json:"created_at"`
	// Restorable is false for entries recorded before these settings existed.
	Restorable bool `json:"restorable"`
}

// Change describes who is changing settings, and an optional last check of
// the resulting policy (for example, that the caller does not lock
// themselves out).
type Change struct {
	ActorID   *uuid.UUID
	IP        string
	UserAgent string
	Reason    string
	DryRun    bool
	Check     func(Policy) error
}

type cacheEntry struct {
	policy  Policy
	expires time.Time
}

// Service stores settings in tenants.settings (key "policies"), versioned by
// tenants.settings_version, with every change in
// tenant_settings_changes_history.
type Service struct {
	db *sql.DB
	// TTL bounds how long another replica may apply an old policy.
	TTL   time.Duration
	cache sync.Map // uuid.UUID -> cacheEntry
}

// DefaultCacheTTL is how long a replica uses a tenant's policy before reading it again.
const DefaultCacheTTL = 30 * time.Second

func NewService(db *sql.DB) *Service {
	return &Service{db: db, TTL: DefaultCacheTTL}
}

var current atomic.Pointer[Service]

// SetDefault makes s the service For reads from.
func SetDefault(s *Service) { current.Store(s) }

// For returns the policy in force for a tenant. Without a configured service
// (tests, tools) it returns the defaults, which equal platform behaviour.
func For(ctx context.Context, tenantID uuid.UUID) (Policy, error) {
	s := current.Load()
	if s == nil || tenantID == uuid.Nil {
		return Defaults(), nil
	}
	return s.Policy(ctx, tenantID)
}

// Policy returns the tenant's effective policy, cached for TTL. When the
// database cannot be read, the last known policy is used if there is one.
func (s *Service) Policy(ctx context.Context, tenantID uuid.UUID) (Policy, error) {
	v, ok := s.cache.Load(tenantID)
	if ok && time.Now().Before(v.(cacheEntry).expires) {
		return v.(cacheEntry).policy, nil
	}
	stored, _, _, err := s.load(ctx, s.db, tenantID, false)
	if err != nil {
		if ok && !errors.Is(err, ErrTenantNotFound) {
			slog.WarnContext(ctx, "tenant policy lookup failed, using the last known policy", "component", "tenant", "tenant_id", tenantID, "error", err)
			return v.(cacheEntry).policy, nil
		}
		return Policy{}, err
	}
	p := policyFrom(stored)
	s.cache.Store(tenantID, cacheEntry{policy: p, expires: time.Now().Add(s.TTL)})
	return p, nil
}

type querier interface {
	QueryRowContext(context.Context, string, ...interface{}) *sql.Row
}

func (s *Service) load(ctx context.Context, q querier, tenantID uuid.UUID, lock bool) (map[string]interface{}, int64, time.Time, error) {
	query := `SELECT COALESCE(settings->'policies', '{}'::jsonb), settings_version, updated_at FROM tenants WHERE tenant_id = $1`
	if lock {
		query += ` FOR UPDATE`
	}
	var raw []byte
	var version int64
	var updated time.Time
	if err := q.QueryRowContext(ctx, query, tenantID).Scan(&raw, &version, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, 0, time.Time{}, ErrTenantNotFound
		}
		return nil, 0, time.Time{}, err
	}
	stored := map[string]interface{}{}
	if err := json.Unmarshal(raw, &stored); err != nil {
		// a non-object value is treated as nothing set
		stored = map[string]interface{}{}
	}
	return stored, version, updated, nil
}

// effective returns every setting's value (stored if valid, else default)
// and the keys stored with a valid value.
func effective(stored map[string]interface{}) (map[string]interface{}, []string) {
	values := make(map[string]interface{}, len(Schema))
	overridden := []string{}
	for _, d := range Schema {
		if raw, ok := stored[d.Key]; ok {
			if n, err := d.Normalize(raw); err == nil {
				values[d.Key] = n
				overridden = append(overridden, d.Key)
				continue
			}
		}
		values[d.Key], _ = d.Normalize(d.Default)
	}
	return values, overridden
}

func document(tenantID uuid.UUID, version int64, updated time.Time, stored map[string]interface{}) *Document {
	values, overridden := effective(stored)
	return &Document{TenantID: tenantID, Version: version, UpdatedAt: updated, Values: values, Overridden: overridden}
}

// Get returns the tenant's settings.
func (s *Service) Get(ctx context.Context, tenantID uuid.UUID) (*Document, error) {
	stored, version, updated, err := s.load(ctx, s.db, tenantID, false)
	if err != nil {
		return nil, err
	}
	return document(tenantID, version, updated, stored), nil
}

// Patch sets the given keys; a null value resets a key to its default.
// expected is the version the caller read.
func (s *Service) Patch(ctx context.Context, tenantID uuid.UUID, expected int64, patch map[string]interface{}, ch Change) (*Document, error) {
	if len(patch) == 0 {
		return nil, &InvalidError{Messages: []string{"no settings to change"}}
	}
	clean := make(map[string]interface{}, len(patch))
	var problems []string
	for key, raw := range patch {
		d, ok := Lookup(key)
		if !ok {
			problems = append(problems, fmt.Sprintf("unknown setting %q", key))
			continue
		}
		if raw == nil {
			clean[key] = nil
			continue
		}
		n, err := d.Normalize(raw)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		clean[key] = n
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, &InvalidError{Messages: problems}
	}
	return s.apply(ctx, tenantID, expected, "update", ch, func(cur map[string]interface{}) map[string]interface{} {
		next := copyMap(cur)
		for k, v := range clean {
			if v == nil {
				delete(next, k)
			} else {
				next[k] = v
			}
		}
		return next
	})
}

// Restore sets the settings back to what they were after history entry id.
func (s *Service) Restore(ctx context.Context, tenantID uuid.UUID, historyID, expected int64, ch Change) (*Document, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(new_settings->'policies', 'null'::jsonb) FROM tenant_settings_changes_history WHERE id = $1 AND tenant_id = $2`,
		historyID, tenantID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrHistoryNotFound
	}
	if err != nil {
		return nil, err
	}
	var target map[string]interface{}
	if err := json.Unmarshal(raw, &target); err != nil || target == nil {
		return nil, &InvalidError{Messages: []string{"this entry was recorded before the current settings existed and cannot be restored"}}
	}
	return s.apply(ctx, tenantID, expected, "restore", ch, func(map[string]interface{}) map[string]interface{} {
		next := map[string]interface{}{}
		for _, d := range Schema {
			if v, ok := target[d.Key]; ok {
				if n, err := d.Normalize(v); err == nil {
					next[d.Key] = n
				}
			}
		}
		return next
	})
}

func (s *Service) apply(ctx context.Context, tenantID uuid.UUID, expected int64, changeType string, ch Change, build func(map[string]interface{}) map[string]interface{}) (*Document, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := database.ScopeToTenant(ctx, tx, tenantID); err != nil {
		return nil, err
	}
	stored, version, updated, err := s.load(ctx, tx, tenantID, true)
	if err != nil {
		return nil, err
	}
	if expected != version {
		return nil, &ConflictError{Current: version}
	}
	// keep only valid known keys, so stray or legacy keys are dropped on write
	curValues, curOverridden := effective(stored)
	cur := map[string]interface{}{}
	for _, k := range curOverridden {
		cur[k] = curValues[k]
	}
	next := build(cur)
	nextValues, _ := effective(next)

	changes := diff(curValues, nextValues)
	if ch.Check != nil {
		if err := ch.Check(policyFrom(next)); err != nil {
			return nil, &InvalidError{Messages: []string{err.Error()}}
		}
	}
	if ch.DryRun {
		return document(tenantID, version, updated, next), nil
	}
	if len(changes) == 0 && reflect.DeepEqual(cur, next) {
		// nothing to record: answer with the current state
		return document(tenantID, version, updated, cur), nil
	}

	nextJSON, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	var newVersion int64
	err = tx.QueryRowContext(ctx,
		`UPDATE tenants
		    SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{policies}', $1::jsonb, true),
		        settings_version = settings_version + 1, updated_at = CURRENT_TIMESTAMP
		  WHERE tenant_id = $2
		RETURNING settings_version, updated_at`, nextJSON, tenantID).Scan(&newVersion, &updated)
	if err != nil {
		return nil, err
	}

	oldJSON, _ := json.Marshal(map[string]interface{}{"policies": cur})
	newJSON, _ := json.Marshal(map[string]interface{}{"policies": next})
	keys := make([]string, len(changes))
	for i, c := range changes {
		keys[i] = c.Key
	}
	diffJSON, _ := json.Marshal(map[string]interface{}{"keys": keys, "changes": changes})
	var section interface{}
	if groups := groupsOf(keys); len(groups) == 1 {
		section = groups[0]
	}
	var ip interface{}
	if parsed := net.ParseIP(ch.IP); parsed != nil {
		ip = parsed.String()
	}
	var reason interface{}
	if r := strings.TrimSpace(ch.Reason); r != "" {
		if len(r) > 500 {
			r = r[:500]
		}
		reason = r
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO tenant_settings_changes_history
			(tenant_id, changed_by, change_type, section, old_settings, new_settings, diff, change_reason, ip_address, user_agent, version)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		tenantID, ch.ActorID, changeType, section, oldJSON, newJSON, diffJSON, reason, ip, ch.UserAgent, newVersion); err != nil {
		return nil, fmt.Errorf("record settings history: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	s.cache.Delete(tenantID)
	return document(tenantID, newVersion, updated, next), nil
}

// History returns changes newest first: up to limit entries older than
// before (0 for the newest).
func (s *Service) History(ctx context.Context, tenantID uuid.UUID, limit int, before int64) ([]HistoryEntry, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT h.id, h.version, h.change_type, h.changed_by, COALESCE(u.username, ''),
		        COALESCE(h.diff, '{}'::jsonb), COALESCE(h.change_reason, ''), h.created_at,
		        COALESCE(h.new_settings ? 'policies', false)
		   FROM tenant_settings_changes_history h
		   LEFT JOIN users u ON u.user_id = h.changed_by AND u.tenant_id = h.tenant_id
		  WHERE h.tenant_id = $1 AND ($2::bigint = 0 OR h.id < $2::bigint)
		  ORDER BY h.id DESC LIMIT $3`, tenantID, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HistoryEntry{}
	for rows.Next() {
		var e HistoryEntry
		var version sql.NullInt64
		var by uuid.NullUUID
		var diffRaw []byte
		if err := rows.Scan(&e.ID, &version, &e.ChangeType, &by, &e.ActorName, &diffRaw, &e.Reason, &e.CreatedAt, &e.Restorable); err != nil {
			return nil, err
		}
		if version.Valid {
			e.Version = &version.Int64
		}
		if by.Valid {
			e.ChangedBy = &by.UUID
		}
		var d struct {
			Changes  []ValueChange `json:"changes"`
			Sections []string      `json:"sections"`
		}
		_ = json.Unmarshal(diffRaw, &d)
		e.Changes = d.Changes
		if e.Changes == nil {
			e.Changes = []ValueChange{}
			// entries from the earlier settings document only named sections
			for _, sec := range d.Sections {
				e.Changes = append(e.Changes, ValueChange{Key: "legacy." + sec})
			}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func copyMap(m map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// diff lists the settings whose effective value differs, in schema order.
func diff(before, after map[string]interface{}) []ValueChange {
	var out []ValueChange
	for _, d := range Schema {
		if !reflect.DeepEqual(before[d.Key], after[d.Key]) {
			out = append(out, ValueChange{Key: d.Key, Old: before[d.Key], New: after[d.Key]})
		}
	}
	return out
}

func groupsOf(keys []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, k := range keys {
		if d, ok := Lookup(k); ok && !seen[d.Group] {
			seen[d.Group] = true
			out = append(out, d.Group)
		}
	}
	return out
}
