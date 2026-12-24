// Package ratelimit limits request rates per key (a client IP, a user, an
// account) with the generic cell rate algorithm (GCRA).
//
// GCRA keeps one timestamp per key, the "theoretical arrival time", so a check
// is O(1) in time and memory whatever the rate. With Redis the check runs as
// one Lua script, atomically, so every replica shares the same budget. When
// Redis is unreachable the limiter falls back to an in-memory store: each
// replica then enforces the limit on its own (looser, but never off).
package ratelimit

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

// Limit allows Rate requests per Period, with bursts of up to Burst requests.
type Limit struct {
	Rate   int
	Period time.Duration
	Burst  int
}

// PerMinute is a limit of n requests a minute with bursts of burst.
func PerMinute(n, burst int) Limit {
	return Limit{Rate: n, Period: time.Minute, Burst: burst}
}

// Valid reports whether the limit can be enforced; a zero limit means "off".
func (l Limit) Valid() bool {
	return l.Rate > 0 && l.Period > 0 && l.Burst > 0
}

// emission is the time one request "costs".
func (l Limit) emission() time.Duration {
	return l.Period / time.Duration(l.Rate)
}

// Result of one check.
type Result struct {
	Allowed bool
	// Remaining requests that would be allowed right now.
	Remaining int
	// RetryAfter is how long to wait before the next request is allowed
	// (zero when allowed).
	RetryAfter time.Duration
	// ResetAfter is how long until the full burst is available again.
	ResetAfter time.Duration
}

// Store checks and records one request against a key.
type Store interface {
	Allow(ctx context.Context, key string, l Limit) (Result, error)
}

// gcra applies one request at now to the stored arrival time tat (zero: no
// history) and returns the new arrival time to store (zero: keep the old one).
func gcra(now, tat time.Time, l Limit) (Result, time.Time) {
	e := l.emission()
	tolerance := e * time.Duration(l.Burst)
	if tat.Before(now) {
		tat = now
	}
	newTat := tat.Add(e)
	allowAt := newTat.Add(-tolerance)
	diff := now.Sub(allowAt)
	if diff < 0 {
		return Result{Allowed: false, RetryAfter: -diff, ResetAfter: tat.Sub(now)}, time.Time{}
	}
	return Result{Allowed: true, Remaining: int(diff / e), ResetAfter: newTat.Sub(now)}, newTat
}

// --- Redis ---------------------------------------------------------------

// gcraScript is gcra() in Lua. Times are seconds as floats, taken from the
// Redis server clock so replicas with skewed clocks agree.
var gcraScript = redis.NewScript(`
local key = KEYS[1]
local emission = tonumber(ARGV[1])
local tolerance = tonumber(ARGV[2])
local t = redis.call("TIME")
local now = tonumber(t[1]) + tonumber(t[2]) / 1000000
local tat = tonumber(redis.call("GET", key) or "0")
if tat < now then tat = now end
local new_tat = tat + emission
local diff = now - (new_tat - tolerance)
if diff < 0 then
  return {0, "0", tostring(-diff), tostring(tat - now)}
end
redis.call("SET", key, tostring(new_tat), "PX", math.ceil((new_tat - now) * 1000))
return {1, tostring(math.floor(diff / emission)), "0", tostring(new_tat - now)}
`)

// RedisStore keeps limits in Redis, shared by every replica.
type RedisStore struct {
	Client *redis.Client
	Prefix string
}

func (s *RedisStore) Allow(ctx context.Context, key string, l Limit) (Result, error) {
	e := l.emission()
	raw, err := gcraScript.Run(ctx, s.Client, []string{s.Prefix + key},
		e.Seconds(), (e * time.Duration(l.Burst)).Seconds()).Slice()
	if err != nil {
		return Result{}, err
	}
	if len(raw) != 4 {
		return Result{}, errors.New("ratelimit: unexpected script reply")
	}
	allowed, _ := raw[0].(int64)
	remaining, _ := strconv.ParseFloat(str(raw[1]), 64)
	retry, _ := strconv.ParseFloat(str(raw[2]), 64)
	reset, _ := strconv.ParseFloat(str(raw[3]), 64)
	return Result{
		Allowed:    allowed == 1,
		Remaining:  int(remaining),
		RetryAfter: seconds(retry),
		ResetAfter: seconds(reset),
	}, nil
}

func str(v interface{}) string {
	s, _ := v.(string)
	return s
}

func seconds(f float64) time.Duration {
	if f <= 0 || math.IsNaN(f) {
		return 0
	}
	return time.Duration(f * float64(time.Second))
}

// --- Memory --------------------------------------------------------------

// MemoryStore keeps limits in this process. MaxKeys bounds its memory: when
// full, expired entries are dropped first, then the store starts over (an
// attacker cycling keys can then only reset its own budgets, never grow
// memory).
type MemoryStore struct {
	MaxKeys int
	now     func() time.Time

	mu   sync.Mutex
	tats map[string]time.Time
}

// NewMemoryStore returns an in-process store holding up to maxKeys keys.
func NewMemoryStore(maxKeys int) *MemoryStore {
	if maxKeys <= 0 {
		maxKeys = 100_000
	}
	return &MemoryStore{MaxKeys: maxKeys, now: time.Now, tats: map[string]time.Time{}}
}

func (s *MemoryStore) Allow(_ context.Context, key string, l Limit) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	res, newTat := gcra(now, s.tats[key], l)
	if !newTat.IsZero() {
		if _, ok := s.tats[key]; !ok && len(s.tats) >= s.MaxKeys {
			s.sweep(now)
		}
		s.tats[key] = newTat
	}
	return res, nil
}

func (s *MemoryStore) sweep(now time.Time) {
	for k, tat := range s.tats {
		if !tat.After(now) {
			delete(s.tats, k)
		}
	}
	if len(s.tats) >= s.MaxKeys {
		s.tats = map[string]time.Time{}
	}
}

// --- Fallback ------------------------------------------------------------

// FallbackStore uses Primary and, when it fails, Fallback. Limiting is never
// skipped because a store is down.
type FallbackStore struct {
	Primary  Store
	Fallback Store

	lastLog atomic.Int64
}

func (s *FallbackStore) Allow(ctx context.Context, key string, l Limit) (Result, error) {
	if s.Primary != nil {
		res, err := s.Primary.Allow(ctx, key, l)
		if err == nil {
			return res, nil
		}
		s.logFailure(err)
	}
	return s.Fallback.Allow(ctx, key, l)
}

// logFailure logs a primary failure at most once a minute.
func (s *FallbackStore) logFailure(err error) {
	now := time.Now().Unix()
	last := s.lastLog.Load()
	if now-last >= 60 && s.lastLog.CompareAndSwap(last, now) {
		slog.Warn("rate limit store unavailable, enforcing per replica", "component", "ratelimit", "error", err)
	}
}

// New returns the store to use: Redis with an in-memory fallback, or memory
// alone when there is no Redis.
func New(client *redis.Client) Store {
	mem := NewMemoryStore(0)
	if client == nil {
		return mem
	}
	return &FallbackStore{Primary: &RedisStore{Client: client, Prefix: "rl:"}, Fallback: mem}
}
