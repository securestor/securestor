package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/metrics"

	"github.com/redis/go-redis/v9"
)

// Lockout protects password sign-in (web login and registry Basic auth)
// against guessing without letting an attacker lock real users out. The design
// follows "smart lockout" (Microsoft Entra, AD FS): failures are counted
// separately for each (account, source IP) pair, for each source IP, and for
// the account as a whole from unfamiliar IPs only. An IP becomes familiar for an
// account after a successful sign-in from it.
//
//   - Pair: 5 failures from one IP for one account lock that pair. The attacker's
//     IP is stopped; the user, signing in from elsewhere, is not.
//   - IP: 30 failures from one IP across any accounts (password spraying)
//     block password sign-in from that IP.
//   - Account: 20 failures from unfamiliar IPs (a distributed attack) lock the
//     account for unfamiliar IPs only. Familiar IPs keep working.
//
// NIST SP 800-63B-4 asks verifiers to limit failed attempts per account; this
// stays well under its ceiling of 100 while keeping the account usable.
//
// Counters live in Redis so replicas share them. If Redis fails, each replica
// keeps counting in memory: protection weakens to per replica but never stops.
const (
	// MaxFailedAttempts is the number of failures from one IP that lock that
	// IP out of one account.
	MaxFailedAttempts = 5
	// LockoutDuration is how long a pair or IP lock lasts.
	LockoutDuration = 15 * time.Minute
	// AttemptWindow is the window for counting pair and IP failures.
	AttemptWindow = 15 * time.Minute

	// MaxIPFailures is the number of failures from one IP, across accounts,
	// that block password sign-in from it.
	MaxIPFailures = 30

	// MaxUnfamiliarFailures is the number of failures from unfamiliar IPs that
	// lock an account for unfamiliar IPs.
	MaxUnfamiliarFailures = 20
	// UnfamiliarWindow is the window for counting them.
	UnfamiliarWindow = time.Hour
	// AccountLockoutDuration is how long an account lock lasts.
	AccountLockoutDuration = 30 * time.Minute

	// FamiliarFor is how long an IP stays familiar after a successful sign-in.
	FamiliarFor = 30 * 24 * time.Hour
)

// Lock scopes, as reported by LockedError.
const (
	ScopePair    = "pair"
	ScopeIP      = "ip"
	ScopeAccount = "account"
)

// LockedError is returned while sign-in is refused.
type LockedError struct {
	Scope      string
	RetryAfter time.Duration
}

func (e *LockedError) Error() string {
	wait := minutesText(e.RetryAfter)
	switch e.Scope {
	case ScopeIP:
		return fmt.Sprintf("too many failed sign-ins from this network. Try again in %s", wait)
	case ScopeAccount:
		return fmt.Sprintf("this account is temporarily protected after repeated failed sign-ins from unfamiliar locations. "+
			"Try again in %s, sign in from a device you have used before, or reset your password", wait)
	default:
		return fmt.Sprintf("your account has been temporarily locked due to multiple failed login attempts. "+
			"Please try again in %s or contact support for assistance", wait)
	}
}

func minutesText(d time.Duration) string {
	minutes := int((d + time.Minute - 1) / time.Minute)
	if minutes < 1 {
		minutes = 1
	}
	if minutes == 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", minutes)
}

// LockoutService implements the policy above.
type LockoutService struct {
	store lockStore
}

// NewLockoutService keeps counters in Redis, falling back to memory when Redis
// fails. With a nil client it counts in memory only (one replica).
func NewLockoutService(redisClient *redis.Client) *LockoutService {
	mem := newMemoryLockStore()
	var store lockStore = mem
	if redisClient != nil {
		store = &fallbackLockStore{primary: &redisLockStore{c: redisClient}, fallback: mem}
	}
	return &LockoutService{store: store}
}

func normalize(username string) string {
	return strings.ToLower(strings.TrimSpace(username))
}

func pairKey(user, ip string) string   { return "lockout:pair:" + user + "|" + ip }
func pairCount(user, ip string) string { return "failed_attempts:pair:" + user + "|" + ip }
func ipKey(ip string) string           { return "lockout:ip:" + ip }
func ipCount(ip string) string         { return "failed_attempts:ip:" + ip }
func accountKey(user string) string    { return "lockout:account:" + user }
func accountCount(user string) string  { return "failed_attempts:account:" + user }
func familiarKey(user string) string   { return "auth:familiar:" + user }

// CheckLockout returns a *LockedError if the caller (the client IP in ctx) may
// not try a password for identifier now.
func (s *LockoutService) CheckLockout(ctx context.Context, identifier string) error {
	user, ip := normalize(identifier), ClientIP(ctx)
	if ttl := s.lockedFor(ctx, pairKey(user, ip)); ttl > 0 {
		return &LockedError{Scope: ScopePair, RetryAfter: ttl}
	}
	if ttl := s.lockedFor(ctx, ipKey(ip)); ttl > 0 {
		return &LockedError{Scope: ScopeIP, RetryAfter: ttl}
	}
	if ttl := s.lockedFor(ctx, accountKey(user)); ttl > 0 && !s.familiar(ctx, user, ip) {
		return &LockedError{Scope: ScopeAccount, RetryAfter: ttl}
	}
	return nil
}

// RecordFailedAttempt counts a failed password for identifier from the client
// IP in ctx. It returns a *LockedError when this failure set a lock.
func (s *LockoutService) RecordFailedAttempt(ctx context.Context, identifier string) error {
	user, ip := normalize(identifier), ClientIP(ctx)
	var locked error

	if n, err := s.store.incr(ctx, pairCount(user, ip), AttemptWindow); err == nil && n >= MaxFailedAttempts {
		if s.setLock(ctx, pairKey(user, ip), LockoutDuration, pairCount(user, ip)) {
			s.info("[SECURITY] Sign-in locked for account %q from %s after %d failures", user, ip, n)
			locked = &LockedError{Scope: ScopePair, RetryAfter: LockoutDuration}
			metrics.Security("lockout", string(ScopePair))
		}
	}
	if n, err := s.store.incr(ctx, ipCount(ip), AttemptWindow); err == nil && n >= MaxIPFailures {
		if s.setLock(ctx, ipKey(ip), LockoutDuration, ipCount(ip)) {
			s.info("[SECURITY] Password sign-in blocked from %s after %d failures across accounts", ip, n)
			metrics.Security("lockout", string(ScopeIP))
			if locked == nil {
				locked = &LockedError{Scope: ScopeIP, RetryAfter: LockoutDuration}
			}
		}
	}
	if !s.familiar(ctx, user, ip) {
		if n, err := s.store.incr(ctx, accountCount(user), UnfamiliarWindow); err == nil && n >= MaxUnfamiliarFailures {
			if s.setLock(ctx, accountKey(user), AccountLockoutDuration, accountCount(user)) {
				s.info("[SECURITY] Account %q locked for unfamiliar locations after %d failures", user, n)
				metrics.Security("lockout", string(ScopeAccount))
				if locked == nil {
					locked = &LockedError{Scope: ScopeAccount, RetryAfter: AccountLockoutDuration}
				}
			}
		}
	}
	return locked
}

// RecordSuccess clears the caller's failures for identifier and remembers the
// client IP as familiar for it.
func (s *LockoutService) RecordSuccess(ctx context.Context, identifier string) {
	user, ip := normalize(identifier), ClientIP(ctx)
	s.ClearAttempts(ctx, identifier)
	if ip != "unknown" {
		if err := s.store.addMember(ctx, familiarKey(user), ip, FamiliarFor); err != nil {
			s.errorf("Failed to record familiar sign-in location", err)
		}
	}
}

// ClearAttempts clears the failures counted for identifier from the client IP
// in ctx, and the account-wide count. Locks set against other IPs stay.
func (s *LockoutService) ClearAttempts(ctx context.Context, identifier string) {
	user, ip := normalize(identifier), ClientIP(ctx)
	if err := s.store.del(ctx, pairCount(user, ip), pairKey(user, ip), accountCount(user), accountKey(user)); err != nil {
		s.errorf("Failed to clear failed attempts counter", err)
	}
}

// GetFailedAttempts returns the failures counted for identifier from the
// client IP in ctx.
func (s *LockoutService) GetFailedAttempts(ctx context.Context, identifier string) (int64, error) {
	return s.store.count(ctx, pairCount(normalize(identifier), ClientIP(ctx)))
}

// UnlockAccount lifts the account-wide lock and the lock for the client IP in
// ctx (for administrators and support).
func (s *LockoutService) UnlockAccount(ctx context.Context, identifier string) error {
	user, ip := normalize(identifier), ClientIP(ctx)
	err := s.store.del(ctx, accountKey(user), accountCount(user), pairKey(user, ip), pairCount(user, ip))
	if err != nil {
		s.errorf("Failed to unlock account", err)
	}
	s.info("[SECURITY] Account manually unlocked: %s", user)
	return err
}

// LockoutStatus describes the lock state seen by the client IP in ctx.
type LockoutStatus struct {
	IsLocked       bool          `json:"is_locked"`
	FailedAttempts int64         `json:"failed_attempts"`
	RemainingTime  time.Duration `json:"remaining_time,omitempty"`
	MaxAttempts    int64         `json:"max_attempts"`
	Scope          string        `json:"scope,omitempty"`
}

// GetLockoutStatus returns the lock state for identifier seen from the client
// IP in ctx.
func (s *LockoutService) GetLockoutStatus(ctx context.Context, identifier string) (*LockoutStatus, error) {
	status := &LockoutStatus{MaxAttempts: MaxFailedAttempts}
	var locked *LockedError
	if err := s.CheckLockout(ctx, identifier); errors.As(err, &locked) {
		status.IsLocked, status.RemainingTime, status.Scope = true, locked.RetryAfter, locked.Scope
		return status, nil
	}
	n, err := s.GetFailedAttempts(ctx, identifier)
	if err != nil {
		return nil, err
	}
	status.FailedAttempts = n
	return status, nil
}

func (s *LockoutService) lockedFor(ctx context.Context, key string) time.Duration {
	ttl, err := s.store.ttl(ctx, key)
	if err != nil {
		return 0
	}
	return ttl
}

// setLock sets a lock and resets its counter; false if the lock was not set.
func (s *LockoutService) setLock(ctx context.Context, key string, ttl time.Duration, counter string) bool {
	if err := s.store.lock(ctx, key, ttl); err != nil {
		s.errorf("Failed to set lockout", err)
		return false
	}
	_ = s.store.del(ctx, counter)
	return true
}

func (s *LockoutService) familiar(ctx context.Context, user, ip string) bool {
	if ip == "unknown" {
		return false
	}
	ok, err := s.store.isMember(ctx, familiarKey(user), ip)
	return err == nil && ok
}

func (s *LockoutService) info(format string, args ...interface{}) {
	slog.Info(fmt.Sprintf(format, args...))
}

func (s *LockoutService) errorf(msg string, err error) {
	slog.Error(msg, "error", err)
}

// --- stores --------------------------------------------------------------

type lockStore interface {
	// incr adds one to a counter, starting its window on the first failure.
	incr(ctx context.Context, key string, window time.Duration) (int64, error)
	count(ctx context.Context, key string) (int64, error)
	lock(ctx context.Context, key string, ttl time.Duration) error
	// ttl is the time a lock has left (zero: not locked).
	ttl(ctx context.Context, key string) (time.Duration, error)
	del(ctx context.Context, keys ...string) error
	addMember(ctx context.Context, set, member string, ttl time.Duration) error
	isMember(ctx context.Context, set, member string) (bool, error)
}

type redisLockStore struct{ c *redis.Client }

// incrScript counts a failure and starts the window on the first one,
// atomically and on any Redis version.
var incrScript = redis.NewScript(`
local n = redis.call("INCR", KEYS[1])
if n == 1 then redis.call("PEXPIRE", KEYS[1], ARGV[1]) end
return n
`)

func (r *redisLockStore) incr(ctx context.Context, key string, window time.Duration) (int64, error) {
	return incrScript.Run(ctx, r.c, []string{key}, window.Milliseconds()).Int64()
}

func (r *redisLockStore) count(ctx context.Context, key string) (int64, error) {
	n, err := r.c.Get(ctx, key).Int64()
	if err == redis.Nil {
		return 0, nil
	}
	return n, err
}

func (r *redisLockStore) lock(ctx context.Context, key string, ttl time.Duration) error {
	return r.c.Set(ctx, key, "1", ttl).Err()
}

func (r *redisLockStore) ttl(ctx context.Context, key string) (time.Duration, error) {
	d, err := r.c.PTTL(ctx, key).Result()
	if err != nil || d < 0 {
		return 0, err
	}
	return d, nil
}

func (r *redisLockStore) del(ctx context.Context, keys ...string) error {
	return r.c.Del(ctx, keys...).Err()
}

func (r *redisLockStore) addMember(ctx context.Context, set, member string, ttl time.Duration) error {
	pipe := r.c.TxPipeline()
	pipe.SAdd(ctx, set, member)
	pipe.Expire(ctx, set, ttl)
	_, err := pipe.Exec(ctx)
	return err
}

func (r *redisLockStore) isMember(ctx context.Context, set, member string) (bool, error) {
	return r.c.SIsMember(ctx, set, member).Result()
}

// memoryLockStore keeps counters in this process. It is bounded: past
// maxEntries, expired entries are dropped first.
type memoryLockStore struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]*memEntry
	max     int
}

type memEntry struct {
	n       int64
	until   time.Time
	members map[string]time.Time
}

func newMemoryLockStore() *memoryLockStore {
	return &memoryLockStore{now: time.Now, entries: map[string]*memEntry{}, max: 100_000}
}

func (m *memoryLockStore) get(key string, create bool, ttl time.Duration) *memEntry {
	now := m.now()
	e := m.entries[key]
	if e != nil && !e.until.After(now) {
		delete(m.entries, key)
		e = nil
	}
	if e == nil && create {
		if len(m.entries) >= m.max {
			for k, v := range m.entries {
				if !v.until.After(now) {
					delete(m.entries, k)
				}
			}
		}
		e = &memEntry{until: now.Add(ttl)}
		m.entries[key] = e
	}
	return e
}

func (m *memoryLockStore) incr(_ context.Context, key string, window time.Duration) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.get(key, true, window)
	e.n++
	return e.n, nil
}

func (m *memoryLockStore) count(_ context.Context, key string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.get(key, false, 0); e != nil {
		return e.n, nil
	}
	return 0, nil
}

func (m *memoryLockStore) lock(_ context.Context, key string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.get(key, true, ttl)
	e.until = m.now().Add(ttl)
	return nil
}

func (m *memoryLockStore) ttl(_ context.Context, key string) (time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.get(key, false, 0); e != nil {
		return e.until.Sub(m.now()), nil
	}
	return 0, nil
}

func (m *memoryLockStore) del(_ context.Context, keys ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		delete(m.entries, k)
	}
	return nil
}

func (m *memoryLockStore) addMember(_ context.Context, set, member string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.get(set, true, ttl)
	e.until = m.now().Add(ttl)
	if e.members == nil {
		e.members = map[string]time.Time{}
	}
	e.members[member] = e.until
	return nil
}

func (m *memoryLockStore) isMember(_ context.Context, set, member string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.get(set, false, 0)
	return e != nil && e.members[member].After(m.now()), nil
}

// fallbackLockStore uses Redis and, for any call Redis fails, memory.
type fallbackLockStore struct {
	primary, fallback lockStore
	mu                sync.Mutex
	lastLog           time.Time
}

func (f *fallbackLockStore) failed(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.lastLog) >= time.Minute {
		f.lastLog = time.Now()
		slog.Error("Lockout store unavailable, counting per replica", "error", err)
	}
}

func (f *fallbackLockStore) incr(ctx context.Context, key string, w time.Duration) (int64, error) {
	n, err := f.primary.incr(ctx, key, w)
	if err == nil {
		return n, nil
	}
	f.failed(err)
	return f.fallback.incr(ctx, key, w)
}

func (f *fallbackLockStore) count(ctx context.Context, key string) (int64, error) {
	n, err := f.primary.count(ctx, key)
	if err == nil {
		return n, nil
	}
	f.failed(err)
	return f.fallback.count(ctx, key)
}

func (f *fallbackLockStore) lock(ctx context.Context, key string, ttl time.Duration) error {
	if err := f.primary.lock(ctx, key, ttl); err != nil {
		f.failed(err)
		return f.fallback.lock(ctx, key, ttl)
	}
	return nil
}

// ttl prefers Redis, so a lock lifted or expired there is lifted everywhere.
// Locks set in memory while Redis was down still count on this replica.
func (f *fallbackLockStore) ttl(ctx context.Context, key string) (time.Duration, error) {
	local, _ := f.fallback.ttl(ctx, key)
	d, err := f.primary.ttl(ctx, key)
	if err != nil {
		f.failed(err)
		return local, nil
	}
	if local > d {
		return local, nil
	}
	return d, nil
}

func (f *fallbackLockStore) del(ctx context.Context, keys ...string) error {
	_ = f.fallback.del(ctx, keys...)
	if err := f.primary.del(ctx, keys...); err != nil {
		f.failed(err)
	}
	return nil
}

func (f *fallbackLockStore) addMember(ctx context.Context, set, member string, ttl time.Duration) error {
	if err := f.primary.addMember(ctx, set, member, ttl); err != nil {
		f.failed(err)
		return f.fallback.addMember(ctx, set, member, ttl)
	}
	return nil
}

func (f *fallbackLockStore) isMember(ctx context.Context, set, member string) (bool, error) {
	ok, err := f.primary.isMember(ctx, set, member)
	if err == nil {
		return ok, nil
	}
	f.failed(err)
	return f.fallback.isMember(ctx, set, member)
}
