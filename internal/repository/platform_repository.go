package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
)

// PlatformRepository backs the platform administration screens. Its queries
// span all tenants by design: the tenant guard admits only platform
// administrators to the routes that use it.
type PlatformRepository struct {
	db *sql.DB
}

func NewPlatformRepository(db *sql.DB) *PlatformRepository {
	return &PlatformRepository{db: db}
}

// TenantCounts counts tenants by lifecycle status.
type TenantCounts struct {
	Total           int `json:"total"`
	Active          int `json:"active"`
	Suspended       int `json:"suspended"`
	PendingDeletion int `json:"pending_deletion"`
}

func (r *PlatformRepository) TenantCounts(ctx context.Context) (TenantCounts, error) {
	var c TenantCounts
	err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*), COUNT(*) FILTER (WHERE status = 'active'), COUNT(*) FILTER (WHERE status = 'suspended'),
		       COUNT(*) FILTER (WHERE status = 'pending_deletion') FROM tenants`).
		Scan(&c.Total, &c.Active, &c.Suspended, &c.PendingDeletion)
	if err != nil {
		return c, fmt.Errorf("count tenants: %w", err)
	}
	return c, nil
}

// PlatformTenant is one tenant with what it uses.
type PlatformTenant struct {
	ID              uuid.UUID  `json:"id"`
	Name            string     `json:"name"`
	Slug            string     `json:"slug"`
	Description     string     `json:"description"`
	ContactEmail    string     `json:"contact_email"`
	Plan            string     `json:"plan"`
	Status          string     `json:"status"`
	StatusReason    string     `json:"status_reason,omitempty"`
	PurgeAfter      *time.Time `json:"purge_after,omitempty"`
	MaxUsers        int        `json:"max_users"`
	MaxRepositories int        `json:"max_repositories"`
	Users           int        `json:"users"`
	Repositories    int        `json:"repositories"`
	Artifacts       int64      `json:"artifacts"`
	StorageBytes    int64      `json:"storage_bytes"`
	CreatedAt       time.Time  `json:"created_at"`
}

// TenantQuery selects tenants. Limit 0 returns all of them (exports).
type TenantQuery struct {
	Search, Status, Sort string
	Limit, Offset        int
}

// tenantSorts is the allowlist of orders; every one ends with a unique key.
var tenantSorts = map[string]string{
	"":          "t.created_at DESC, t.tenant_id",
	"name":      "lower(t.name), t.tenant_id",
	"storage":   "storage_bytes DESC, t.tenant_id",
	"artifacts": "artifacts DESC, t.tenant_id",
	"users":     "users DESC, t.tenant_id",
}

// containsPattern matches text anywhere, taking %, _ and \ literally.
func containsPattern(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.TrimSpace(s)) + "%"
}

// Tenants lists tenants with their usage, and how many match.
func (r *PlatformRepository) Tenants(ctx context.Context, q TenantQuery) ([]PlatformTenant, int, error) {
	order, ok := tenantSorts[q.Sort]
	if !ok {
		order = tenantSorts[""]
	}
	where, args := "WHERE true", []interface{}{}
	if s := strings.TrimSpace(q.Search); s != "" {
		args = append(args, containsPattern(s))
		where += fmt.Sprintf(" AND (t.name ILIKE $%[1]d OR t.slug ILIKE $%[1]d OR t.contact_email ILIKE $%[1]d)", len(args))
	}
	if q.Status != "" {
		args = append(args, q.Status)
		where += fmt.Sprintf(" AND t.status = $%d", len(args))
	}
	var total int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tenants t `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count tenants: %w", err)
	}
	page := ""
	if q.Limit > 0 {
		args = append(args, q.Limit, q.Offset)
		page = fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	}
	// Subqueries: joining users and artifacts would multiply each by the other.
	rows, err := r.db.QueryContext(ctx, `
		SELECT t.tenant_id, t.name, t.slug, COALESCE(t.description, ''), COALESCE(t.contact_email, ''), COALESCE(t.plan, ''),
		       t.status, COALESCE(t.suspension_reason, ''), t.purge_after, COALESCE(t.max_users, 0), COALESCE(t.max_repositories, 0), t.created_at,
		       (SELECT COUNT(*) FROM users u WHERE u.tenant_id = t.tenant_id AND u.is_active AND NOT u.is_service_account) AS users,
		       (SELECT COUNT(*) FROM repositories p WHERE p.tenant_id = t.tenant_id) AS repositories,
		       a.artifacts, a.storage_bytes
		FROM tenants t
		CROSS JOIN LATERAL (SELECT COUNT(*) AS artifacts, COALESCE(SUM(x.size), 0)::bigint AS storage_bytes
		                    FROM artifacts x WHERE x.tenant_id = t.tenant_id) a
		`+where+` ORDER BY `+order+page, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list tenants: %w", err)
	}
	defer rows.Close()
	out := []PlatformTenant{}
	for rows.Next() {
		var t PlatformTenant
		if err := rows.Scan(&t.ID, &t.Name, &t.Slug, &t.Description, &t.ContactEmail, &t.Plan,
			&t.Status, &t.StatusReason, &t.PurgeAfter, &t.MaxUsers, &t.MaxRepositories, &t.CreatedAt,
			&t.Users, &t.Repositories, &t.Artifacts, &t.StorageBytes); err != nil {
			return nil, 0, fmt.Errorf("scan tenant: %w", err)
		}
		out = append(out, t)
	}
	return out, total, rows.Err()
}

// TenantNames resolves tenant IDs for display.
func (r *PlatformRepository) TenantNames(ctx context.Context, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT tenant_id::text, name FROM tenants WHERE tenant_id::text = ANY($1)`, pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("tenant names: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, fmt.Errorf("tenant names: %w", err)
		}
		out[id] = name
	}
	return out, rows.Err()
}

// PlatformUser is a person as the platform administration sees them.
type PlatformUser struct {
	ID              uuid.UUID  `json:"id"`
	Username        string     `json:"username"`
	Email           string     `json:"email"`
	DisplayName     string     `json:"display_name"`
	TenantID        uuid.UUID  `json:"tenant_id"`
	TenantName      string     `json:"tenant_name"`
	IsActive        bool       `json:"is_active"`
	IsPlatformAdmin bool       `json:"is_platform_admin"`
	MFAEnabled      bool       `json:"mfa_enabled"`
	LastLoginAt     *time.Time `json:"last_login_at"`
}

const platformUserQuery = `
	SELECT u.user_id, u.username, u.email,
	       COALESCE(NULLIF(u.display_name, ''), TRIM(CONCAT_WS(' ', u.first_name, u.last_name)), ''),
	       u.tenant_id, t.name, COALESCE(u.is_active, false), COALESCE(u.is_super_admin, false),
	       EXISTS (SELECT 1 FROM user_mfa_settings m WHERE m.user_id = u.user_id AND m.is_mfa_enabled), u.last_login_at
	FROM users u JOIN tenants t ON t.tenant_id = u.tenant_id `

func (r *PlatformRepository) users(ctx context.Context, tail string, args ...interface{}) ([]PlatformUser, error) {
	rows, err := r.db.QueryContext(ctx, platformUserQuery+tail, args...)
	if err != nil {
		return nil, fmt.Errorf("list platform users: %w", err)
	}
	defer rows.Close()
	out := []PlatformUser{}
	for rows.Next() {
		var u PlatformUser
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.TenantID, &u.TenantName,
			&u.IsActive, &u.IsPlatformAdmin, &u.MFAEnabled, &u.LastLoginAt); err != nil {
			return nil, fmt.Errorf("scan platform user: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// Administrators lists the platform administrators.
func (r *PlatformRepository) Administrators(ctx context.Context) ([]PlatformUser, error) {
	return r.users(ctx, `WHERE u.is_super_admin ORDER BY u.is_active DESC, lower(u.username)`)
}

// SearchUsers finds active people in every tenant, for granting access.
func (r *PlatformRepository) SearchUsers(ctx context.Context, search string, limit int) ([]PlatformUser, error) {
	return r.users(ctx, `WHERE u.is_active AND NOT u.is_service_account
		AND (u.username ILIKE $1 OR u.email ILIKE $1 OR u.display_name ILIKE $1) ORDER BY lower(u.username), u.user_id LIMIT $2`,
		containsPattern(search), limit)
}

// Reasons a change of platform administrators is refused.
var (
	ErrNotEligible     = errors.New("only an active person can be a platform administrator")
	ErrNoChange        = errors.New("nothing to change")
	ErrOwnAccess       = errors.New("you cannot remove your own platform administrator access; ask another platform administrator")
	ErrAccessWithdrawn = errors.New("you are no longer a platform administrator")
)

// PlatformAction is a platform administrator's action for the audit trail.
type PlatformAction struct {
	ActorID   uuid.UUID
	Reason    string
	IP        string
	UserAgent string
}

// SetAdministrator grants or removes platform administrator access and
// records it with its reason, in one transaction. Changes take turns and the
// actor must still be an administrator, so two administrators cannot remove
// each other and leave none.
func (r *PlatformRepository) SetAdministrator(ctx context.Context, userID uuid.UUID, grant bool, by PlatformAction) error {
	if !grant && userID == by.ActorID {
		return ErrOwnAccess
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("set platform administrator: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('securestor/platform-administrators'))`); err != nil {
		return fmt.Errorf("set platform administrator: %w", err)
	}
	var actorIsAdmin bool
	err = tx.QueryRowContext(ctx, `SELECT is_super_admin AND is_active FROM users WHERE user_id = $1`, by.ActorID).Scan(&actorIsAdmin)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("set platform administrator: %w", err)
	}
	if !actorIsAdmin {
		return ErrAccessWithdrawn
	}
	var active, service, is bool
	var tenantID uuid.UUID
	var username string
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(is_active, false), is_service_account, COALESCE(is_super_admin, false), tenant_id, username
		FROM users WHERE user_id = $1 FOR UPDATE`, userID).Scan(&active, &service, &is, &tenantID, &username)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("set platform administrator: %w", err)
	}
	if grant && (!active || service) {
		return ErrNotEligible
	}
	if is == grant {
		return ErrNoChange
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET is_super_admin = $2, updated_at = NOW() WHERE user_id = $1`, userID, grant); err != nil {
		return fmt.Errorf("set platform administrator: %w", err)
	}
	action := "administrator.revoked"
	if grant {
		action = "administrator.granted"
	}
	meta, _ := json.Marshal(map[string]string{"username": username})
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO super_admin_actions (user_id, tenant_id, action_type, resource_type, resource_id, justification, ip_address, user_agent, request_metadata, result)
		VALUES ($1, $2, $3, 'user', $4, $5, NULLIF($6, '')::inet, NULLIF($7, ''), $8::jsonb, 'success')`,
		by.ActorID, tenantID, action, userID, by.Reason, by.IP, by.UserAgent, string(meta)); err != nil {
		return fmt.Errorf("record platform administrator change: %w", err)
	}
	return tx.Commit()
}

// ActivityEntry is one event of the platform's own audit trail.
type ActivityEntry struct {
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"` // administrators | license | tenants | access
	Action   string    `json:"action"`
	Detail   string    `json:"detail"`
	Actor    string    `json:"actor"` // empty: the system, or a deleted account
	TenantID string    `json:"tenant_id,omitempty"`
	Tenant   string    `json:"tenant,omitempty"`
	IP       string    `json:"ip,omitempty"`
	Status   int       `json:"status,omitempty"` // HTTP status, for requests
}

// activityQuery joins the three records of platform-level actions: changes of
// administrators, license changes, and what platform administrators did to
// tenants. The command line tool records the account it changed, not who ran it. A lifecycle change writes both its own entry and the request that
// made it; only the first, which has the reason, is listed.
const activityQuery = `
	SELECT created_at, 'administrators' AS kind, action_type AS action,
	       CONCAT_WS(': ', request_metadata->>'username', justification) AS detail, user_id, tenant_id, host(ip_address) AS ip, 0 AS status
	FROM super_admin_actions WHERE action_type LIKE 'administrator.%'
	UNION ALL
	SELECT a.created_at, 'administrators', a.action_type, CONCAT_WS(': ', u.username, a.justification), NULL::uuid, a.tenant_id, NULL, 0
	FROM super_admin_actions a LEFT JOIN users u ON u.user_id = a.user_id WHERE a.action_type LIKE 'cli.%'
	UNION ALL
	SELECT created_at, 'license', 'license.' || event_type, COALESCE(event_message, ''), user_id, NULL::uuid, COALESCE(ip_address, ''), 0
	FROM license_audit_log WHERE event_category = 'lifecycle'
	UNION ALL
	SELECT created_at, CASE WHEN action LIKE 'lifecycle.%' THEN 'tenants' ELSE 'access' END, action,
	       CASE WHEN action LIKE 'lifecycle.%' THEN COALESCE(NULLIF(details->>'reason', ''), details->>'name', '')
	            ELSE COALESCE(details->>'reason', '') END,
	       actor_user_id, tenant_id, COALESCE(ip_address, ''), COALESCE(status_code, 0)
	FROM tenant_audit_log
	WHERE action LIKE 'lifecycle.%'
	   OR (actor_is_super_admin
	       AND (details->>'break_glass' = 'true' OR action LIKE '% /api/v1/encryption/%' OR action LIKE '% /api/v1/cache/%'
	            OR action LIKE '% /api/v1/proxy/cache/%' OR action IN ('POST /api/v1/tenants', 'POST /api/v1/admin/tenants/rls', 'POST /api/v1/admin/tenants/purge-due'))
	       AND action NOT IN ('GET /api/v1/admin/tenants/:tenantId/lifecycle', 'POST /api/v1/admin/tenants/:tenantId/suspend',
	            'POST /api/v1/admin/tenants/:tenantId/reactivate', 'POST /api/v1/admin/tenants/:tenantId/deletion',
	            'DELETE /api/v1/admin/tenants/:tenantId/deletion'))`

// Activity lists platform-level events, newest first, optionally of one kind.
func (r *PlatformRepository) Activity(ctx context.Context, kind string, limit, offset int) ([]ActivityEntry, int, error) {
	var total int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (`+activityQuery+`) e WHERE $1 = '' OR kind = $1`, kind).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count platform activity: %w", err)
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT e.created_at, e.kind, e.action, e.detail, COALESCE(u.username, ''), COALESCE(e.tenant_id::text, ''), COALESCE(t.name, ''), COALESCE(e.ip, ''), e.status
		FROM (`+activityQuery+`) e
		LEFT JOIN users u ON u.user_id = e.user_id LEFT JOIN tenants t ON t.tenant_id = e.tenant_id
		WHERE $1 = '' OR e.kind = $1 ORDER BY e.created_at DESC LIMIT $2 OFFSET $3`, kind, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list platform activity: %w", err)
	}
	defer rows.Close()
	out := []ActivityEntry{}
	for rows.Next() {
		var e ActivityEntry
		if err := rows.Scan(&e.Time, &e.Kind, &e.Action, &e.Detail, &e.Actor, &e.TenantID, &e.Tenant, &e.IP, &e.Status); err != nil {
			return nil, 0, fmt.Errorf("scan platform activity: %w", err)
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// PlatformNode is a running API server.
type PlatformNode struct {
	ID            uuid.UUID `json:"id"`
	Hostname      string    `json:"hostname"`
	Version       string    `json:"version"`
	StartedAt     time.Time `json:"started_at"`
	LastHeartbeat time.Time `json:"last_heartbeat"`
	Alive         bool      `json:"alive"`
}

const (
	heartbeatEvery = 30 * time.Second
	// nodeForgotten removes servers that ended without saying so.
	nodeForgotten = "1 day"
)

// Heartbeat keeps this server listed until ctx ends, then removes it.
func (r *PlatformRepository) Heartbeat(ctx context.Context, node PlatformNode) error {
	sys := database.WithSystemScope(ctx)
	_, err := r.db.ExecContext(sys, `INSERT INTO cluster_nodes (node_id, hostname, version) VALUES ($1, $2, $3)
		ON CONFLICT (node_id) DO UPDATE SET last_heartbeat = now()`, node.ID, node.Hostname, node.Version)
	if err != nil {
		return fmt.Errorf("server heartbeat: %w", err)
	}
	if _, err := r.db.ExecContext(sys, `DELETE FROM cluster_nodes WHERE last_heartbeat < now() - $1::interval`, nodeForgotten); err != nil {
		return fmt.Errorf("server heartbeat: %w", err)
	}
	return nil
}

// RunHeartbeat calls Heartbeat until ctx ends, then takes the server off the list.
func (r *PlatformRepository) RunHeartbeat(ctx context.Context, node PlatformNode, failed func(error)) {
	t := time.NewTicker(heartbeatEvery)
	defer t.Stop()
	for {
		if err := r.Heartbeat(ctx, node); err != nil && ctx.Err() == nil {
			failed(err)
		}
		select {
		case <-ctx.Done():
			bye, cancel := context.WithTimeout(database.WithSystemScope(context.Background()), 3*time.Second)
			defer cancel()
			_, _ = r.db.ExecContext(bye, `DELETE FROM cluster_nodes WHERE node_id = $1`, node.ID)
			return
		case <-t.C:
		}
	}
}

// Nodes lists the servers seen in the last day.
func (r *PlatformRepository) Nodes(ctx context.Context) ([]PlatformNode, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT node_id, hostname, version, started_at, last_heartbeat, last_heartbeat > now() - interval '2 minutes'
		FROM cluster_nodes ORDER BY started_at`)
	if err != nil {
		return nil, fmt.Errorf("list servers: %w", err)
	}
	defer rows.Close()
	out := []PlatformNode{}
	for rows.Next() {
		var n PlatformNode
		if err := rows.Scan(&n.ID, &n.Hostname, &n.Version, &n.StartedAt, &n.LastHeartbeat, &n.Alive); err != nil {
			return nil, fmt.Errorf("scan server: %w", err)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// DatabaseInfo describes the PostgreSQL server.
type DatabaseInfo struct {
	Version        string  `json:"version"`
	SizeBytes      int64   `json:"size_bytes"`
	Connections    int     `json:"connections"`
	MaxConnections int     `json:"max_connections"`
	LatencyMS      float64 `json:"latency_ms"`
}

func (r *PlatformRepository) Database(ctx context.Context) (DatabaseInfo, error) {
	var d DatabaseInfo
	start := time.Now()
	if err := r.db.PingContext(ctx); err != nil {
		return d, fmt.Errorf("database: %w", err)
	}
	d.LatencyMS = float64(time.Since(start).Microseconds()) / 1000
	err := r.db.QueryRowContext(ctx, `SELECT current_setting('server_version'), pg_database_size(current_database()),
		(SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database()), current_setting('max_connections')::int`).
		Scan(&d.Version, &d.SizeBytes, &d.Connections, &d.MaxConnections)
	if err != nil {
		return d, fmt.Errorf("database: %w", err)
	}
	return d, nil
}
