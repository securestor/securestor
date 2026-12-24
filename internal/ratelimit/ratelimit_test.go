package ratelimit

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestMemoryStoreAllowsBurstThenRate(t *testing.T) {
	s := NewMemoryStore(10)
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }
	l := PerMinute(60, 5) // one a second, bursts of 5
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		if r, _ := s.Allow(ctx, "k", l); !r.Allowed {
			t.Fatalf("request %d of the burst refused", i+1)
		}
	}
	r, _ := s.Allow(ctx, "k", l)
	if r.Allowed {
		t.Fatal("request past the burst allowed")
	}
	if r.RetryAfter <= 0 || r.RetryAfter > time.Second {
		t.Fatalf("retry after %v, want up to 1s", r.RetryAfter)
	}
	now = now.Add(time.Second)
	if r, _ := s.Allow(ctx, "k", l); !r.Allowed {
		t.Fatal("request after one emission interval refused")
	}
	if r, _ := s.Allow(ctx, "other", l); !r.Allowed {
		t.Fatal("keys are not independent")
	}
}

func TestMemoryStoreStaysBounded(t *testing.T) {
	s := NewMemoryStore(100)
	for i := 0; i < 1000; i++ {
		s.Allow(context.Background(), string(rune(i)), PerMinute(60, 5))
	}
	if len(s.tats) > 100 {
		t.Fatalf("store holds %d keys, want at most 100", len(s.tats))
	}
}

// Two replicas share one Redis budget.
func TestRedisStoreIsSharedAcrossReplicas(t *testing.T) {
	mr := miniredis.RunT(t)
	a := &RedisStore{Client: redis.NewClient(&redis.Options{Addr: mr.Addr()}), Prefix: "rl:"}
	b := &RedisStore{Client: redis.NewClient(&redis.Options{Addr: mr.Addr()}), Prefix: "rl:"}
	l := PerMinute(60, 4)
	ctx := context.Background()
	allowed := 0
	for i := 0; i < 8; i++ {
		store := a
		if i%2 == 1 {
			store = b
		}
		r, err := store.Allow(ctx, "ip:203.0.113.9", l)
		if err != nil {
			t.Fatal(err)
		}
		if r.Allowed {
			allowed++
		}
	}
	if allowed != 4 {
		t.Fatalf("%d requests allowed across two replicas, want the burst of 4", allowed)
	}
	if ttl := mr.TTL("rl:ip:203.0.113.9"); ttl <= 0 {
		t.Fatalf("key has no expiry (ttl %v): Redis would grow without bound", ttl)
	}
}

// When Redis goes away, limits keep applying from memory.
func TestFallbackStoreKeepsLimitingWhenRedisFails(t *testing.T) {
	mr := miniredis.RunT(t)
	s := New(redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1}))
	mr.Close()
	l := PerMinute(60, 2)
	ctx := context.Background()
	var allowed int
	for i := 0; i < 5; i++ {
		r, err := s.Allow(ctx, "k", l)
		if err != nil {
			t.Fatal(err)
		}
		if r.Allowed {
			allowed++
		}
	}
	if allowed != 2 {
		t.Fatalf("%d allowed with Redis down, want 2 (fail open would allow 5)", allowed)
	}
}
