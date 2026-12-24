package notify

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// ErrNotFound means no notification of this user has that ID.
var ErrNotFound = errors.New("notification not found")

// Notification is one row of a user's inbox.
type Notification struct {
	ID           uuid.UUID  `json:"id"`
	Category     string     `json:"category"`
	Severity     string     `json:"severity"`
	Title        string     `json:"title"`
	Message      string     `json:"message"`
	Link         string     `json:"link,omitempty"`
	ResourceType string     `json:"resource_type,omitempty"`
	ResourceID   string     `json:"resource_id,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	ReadAt       *time.Time `json:"read_at,omitempty"`
}

// Recipient is a user who may receive an event, with their settings.
type Recipient struct {
	UserID uuid.UUID
	Email  string
	Prefs  Preferences
}

// ListQuery selects part of an inbox. Cursor is the value a previous page
// returned as next_cursor.
type ListQuery struct {
	Limit      int
	Cursor     string
	Category   string
	UnreadOnly bool
}

// Page is one page of an inbox.
type Page struct {
	Items      []Notification `json:"items"`
	NextCursor string         `json:"next_cursor,omitempty"`
}

// Store reads and writes notifications in PostgreSQL. Every read and write a
// user makes is filtered by tenant and user, so nobody can see or change
// another person's notifications whatever ID they send.
type Store struct{ db *sql.DB }

// NewStore creates a store.
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// Recipients returns the active users an event goes to, with their settings.
func (s *Store) Recipients(ctx context.Context, ev Event) ([]Recipient, error) {
	var userID interface{}
	if ev.UserID != nil {
		userID = *ev.UserID
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT u.user_id, COALESCE(u.email, ''), COALESCE(p.settings, '{}'::jsonb)
		FROM users u
		LEFT JOIN notification_preferences p ON p.user_id = u.user_id
		WHERE u.tenant_id = $1 AND COALESCE(u.is_active, true)
		  AND CASE WHEN $2::uuid IS NOT NULL THEN u.user_id = $2::uuid
		      ELSE EXISTS (
		        SELECT 1 FROM user_roles ur JOIN roles r ON r.role_id = ur.role_id
		        WHERE ur.user_id = u.user_id AND ur.tenant_id = u.tenant_id
		          AND r.name = ANY($3) AND (ur.expires_at IS NULL OR ur.expires_at > now()))
		      END`,
		ev.TenantID, userID, pq.Array(Audience(ev.Category)))
	if err != nil {
		return nil, fmt.Errorf("notification recipients: %w", err)
	}
	defer rows.Close()
	var out []Recipient
	for rows.Next() {
		var r Recipient
		var raw []byte
		if err := rows.Scan(&r.UserID, &r.Email, &raw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &r.Prefs) // a damaged row falls back to the defaults
		out = append(out, r)
	}
	return out, rows.Err()
}

// Insert stores the event for the given users in one statement and returns
// the users who did not already have it (by dedupe key).
func (s *Store) Insert(ctx context.Context, ev Event, users []uuid.UUID) ([]uuid.UUID, error) {
	if len(users) == 0 {
		return nil, nil
	}
	ids := make([]string, len(users))
	for i, u := range users {
		ids[i] = u.String()
	}
	rows, err := s.db.QueryContext(ctx, `
		INSERT INTO notifications (tenant_id, user_id, category, severity, title, message, link, resource_type, resource_id, dedupe_key)
		SELECT $1, u, $3, $4, $5, $6, NULLIF($7,''), NULLIF($8,''), NULLIF($9,''), NULLIF($10,'')
		FROM unnest($2::uuid[]) AS u
		ON CONFLICT (user_id, dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING
		RETURNING user_id`,
		ev.TenantID, pq.Array(ids), ev.Category, ev.Severity, ev.Title, ev.Message,
		ev.Link, ev.ResourceType, ev.ResourceID, ev.DedupeKey)
	if err != nil {
		return nil, fmt.Errorf("insert notifications: %w", err)
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var u uuid.UUID
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

type cursor struct {
	At time.Time `json:"t"`
	ID uuid.UUID `json:"i"`
}

func encodeCursor(n Notification) string {
	b, _ := json.Marshal(cursor{At: n.CreatedAt, ID: n.ID})
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (*cursor, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("invalid cursor")
	}
	var c cursor
	if json.Unmarshal(b, &c) != nil || c.ID == uuid.Nil {
		return nil, errors.New("invalid cursor")
	}
	return &c, nil
}

// ErrInvalidQuery means the list query cannot be run.
var ErrInvalidQuery = errors.New("invalid query")

// List returns a page of the user's inbox, newest first.
func (s *Store) List(ctx context.Context, tenantID, userID uuid.UUID, q ListQuery) (*Page, error) {
	if q.Limit <= 0 || q.Limit > 100 {
		q.Limit = 20
	}
	if q.Category != "" && !ValidCategory(q.Category) {
		return nil, fmt.Errorf("%w: unknown category %q", ErrInvalidQuery, q.Category)
	}
	cur, err := decodeCursor(q.Cursor)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidQuery, err)
	}
	where := []string{"tenant_id = $1", "user_id = $2"}
	args := []interface{}{tenantID, userID}
	if q.Category != "" {
		args = append(args, q.Category)
		where = append(where, fmt.Sprintf("category = $%d", len(args)))
	}
	if q.UnreadOnly {
		where = append(where, "read_at IS NULL")
	}
	if cur != nil {
		args = append(args, cur.At, cur.ID)
		where = append(where, fmt.Sprintf("(created_at, notification_id) < ($%d, $%d)", len(args)-1, len(args)))
	}
	args = append(args, q.Limit+1)
	rows, err := s.db.QueryContext(ctx, `
		SELECT notification_id, category, severity, title, message, COALESCE(link,''),
		       COALESCE(resource_type,''), COALESCE(resource_id,''), created_at, read_at
		FROM notifications WHERE `+strings.Join(where, " AND ")+`
		ORDER BY created_at DESC, notification_id DESC
		LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("list notifications: %w", err)
	}
	defer rows.Close()
	page := &Page{Items: []Notification{}}
	for rows.Next() {
		var n Notification
		if err := rows.Scan(&n.ID, &n.Category, &n.Severity, &n.Title, &n.Message, &n.Link,
			&n.ResourceType, &n.ResourceID, &n.CreatedAt, &n.ReadAt); err != nil {
			return nil, err
		}
		page.Items = append(page.Items, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(page.Items) > q.Limit {
		page.Items = page.Items[:q.Limit]
		page.NextCursor = encodeCursor(page.Items[q.Limit-1])
	}
	return page, nil
}

// UnreadCap is the most unread notifications counted; the badge shows "99+"
// well before it, and counting stops there however full an inbox gets.
const UnreadCap = 1000

// UnreadCount returns how many of the user's notifications are unread, up to
// UnreadCap.
func (s *Store) UnreadCount(ctx context.Context, tenantID, userID uuid.UUID) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `
		SELECT count(*) FROM (
			SELECT 1 FROM notifications WHERE tenant_id = $1 AND user_id = $2 AND read_at IS NULL LIMIT $3
		) t`, tenantID, userID, UnreadCap).Scan(&n)
	return n, err
}

// MarkRead marks the user's notifications read: the given IDs, or all of
// them when ids is empty. It returns how many changed.
func (s *Store) MarkRead(ctx context.Context, tenantID, userID uuid.UUID, ids []uuid.UUID) (int64, error) {
	var res sql.Result
	var err error
	if len(ids) == 0 {
		res, err = s.db.ExecContext(ctx, `UPDATE notifications SET read_at = now()
			WHERE tenant_id = $1 AND user_id = $2 AND read_at IS NULL`, tenantID, userID)
	} else {
		strs := make([]string, len(ids))
		for i, id := range ids {
			strs[i] = id.String()
		}
		res, err = s.db.ExecContext(ctx, `UPDATE notifications SET read_at = now()
			WHERE tenant_id = $1 AND user_id = $2 AND read_at IS NULL AND notification_id = ANY($3::uuid[])`,
			tenantID, userID, pq.Array(strs))
	}
	if err != nil {
		return 0, fmt.Errorf("mark notifications read: %w", err)
	}
	return res.RowsAffected()
}

// Delete removes one of the user's notifications.
func (s *Store) Delete(ctx context.Context, tenantID, userID, id uuid.UUID) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM notifications
		WHERE tenant_id = $1 AND user_id = $2 AND notification_id = $3`, tenantID, userID, id)
	if err != nil {
		return fmt.Errorf("delete notification: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetPreferences returns the user's settings with defaults filled in.
func (s *Store) GetPreferences(ctx context.Context, tenantID, userID uuid.UUID) (Preferences, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx, `SELECT settings FROM notification_preferences
		WHERE tenant_id = $1 AND user_id = $2`, tenantID, userID).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("load notification preferences: %w", err)
	}
	var p Preferences
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &p)
	}
	return p.Resolve(), nil
}

// SavePreferences stores the user's settings and returns them resolved.
func (s *Store) SavePreferences(ctx context.Context, tenantID, userID uuid.UUID, p Preferences) (Preferences, error) {
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidQuery, err)
	}
	p = p.Resolve()
	raw, _ := json.Marshal(p)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO notification_preferences (user_id, tenant_id, settings, updated_at)
		SELECT $2, $1, $3, now() FROM users WHERE user_id = $2 AND tenant_id = $1
		ON CONFLICT (user_id) DO UPDATE SET settings = EXCLUDED.settings, updated_at = now()
		WHERE notification_preferences.tenant_id = EXCLUDED.tenant_id`, tenantID, userID, raw)
	if err != nil {
		return nil, fmt.Errorf("save notification preferences: %w", err)
	}
	return p, nil
}

// Purge deletes notifications older than the cutoff, a batch at a time, and
// returns how many it deleted.
func (s *Store) Purge(ctx context.Context, before time.Time, batch int) (int64, error) {
	var total int64
	for {
		res, err := s.db.ExecContext(ctx, `DELETE FROM notifications WHERE notification_id IN (
			SELECT notification_id FROM notifications WHERE created_at < $1 LIMIT $2)`, before, batch)
		if err != nil {
			return total, fmt.Errorf("purge notifications: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
		if n < int64(batch) || ctx.Err() != nil {
			return total, ctx.Err()
		}
	}
}
