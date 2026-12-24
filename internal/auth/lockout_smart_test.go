package auth

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func from(ip string) context.Context { return WithClientIP(context.Background(), ip) }

func newLockout(t *testing.T) (*LockoutService, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	return NewLockoutService(redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})), mr
}

func scopeOf(err error) string {
	var locked *LockedError
	if errors.As(err, &locked) {
		return locked.Scope
	}
	return ""
}

// An attacker guessing from one IP locks only that IP out of the account.
func TestAttackerCannotLockUserOut(t *testing.T) {
	s, _ := newLockout(t)
	for i := 0; i < MaxFailedAttempts; i++ {
		s.RecordFailedAttempt(from("203.0.113.66"), "Alice")
	}
	if got := scopeOf(s.CheckLockout(from("203.0.113.66"), "alice")); got != ScopePair {
		t.Fatalf("attacker IP: lock scope %q, want pair", got)
	}
	if err := s.CheckLockout(from("198.51.100.10"), "alice"); err != nil {
		t.Fatalf("user on another IP was locked out: %v", err)
	}
}

// Spraying many accounts from one IP blocks that IP.
func TestPasswordSprayBlocksTheIP(t *testing.T) {
	s, _ := newLockout(t)
	var err error
	for i := 0; i < MaxIPFailures; i++ {
		err = s.RecordFailedAttempt(from("203.0.113.66"), fmt.Sprintf("user%d", i))
	}
	if scopeOf(err) != ScopeIP {
		t.Fatalf("30th failure: %v, want an IP lock", err)
	}
	if got := scopeOf(s.CheckLockout(from("203.0.113.66"), "someone-new")); got != ScopeIP {
		t.Fatalf("sprayer can still try new accounts (scope %q)", got)
	}
	if err := s.CheckLockout(from("198.51.100.10"), "user1"); err != nil {
		t.Fatalf("victim from their own IP refused: %v", err)
	}
}

// A distributed attack locks the account for unfamiliar IPs only; the user's
// familiar IP keeps working.
func TestDistributedAttackSparesFamiliarLocations(t *testing.T) {
	s, _ := newLockout(t)
	s.RecordSuccess(from("198.51.100.10"), "alice") // the user's office

	for i := 0; i < MaxUnfamiliarFailures; i++ {
		s.RecordFailedAttempt(from(fmt.Sprintf("203.0.113.%d", i)), "alice")
	}
	if got := scopeOf(s.CheckLockout(from("192.0.2.200"), "alice")); got != ScopeAccount {
		t.Fatalf("new unfamiliar IP: scope %q, want account", got)
	}
	if err := s.CheckLockout(from("198.51.100.10"), "alice"); err != nil {
		t.Fatalf("familiar IP locked out: %v", err)
	}
}

// Failures from a familiar IP don't count towards the account-wide lock.
func TestFamiliarFailuresDoNotLockTheAccount(t *testing.T) {
	s, _ := newLockout(t)
	s.RecordSuccess(from("198.51.100.10"), "alice")
	for i := 0; i < MaxUnfamiliarFailures+5; i++ {
		s.RecordFailedAttempt(from("198.51.100.10"), "alice")
		s.ClearAttempts(from("198.51.100.10"), "alice") // e.g. the user finally typing it right
	}
	if err := s.CheckLockout(from("192.0.2.1"), "alice"); err != nil {
		t.Fatalf("typos at the office locked the account elsewhere: %v", err)
	}
}

// Replicas share locks through Redis.
func TestLocksAreSharedAcrossReplicas(t *testing.T) {
	mr := miniredis.RunT(t)
	a := NewLockoutService(redis.NewClient(&redis.Options{Addr: mr.Addr()}))
	b := NewLockoutService(redis.NewClient(&redis.Options{Addr: mr.Addr()}))
	for i := 0; i < MaxFailedAttempts; i++ {
		if i%2 == 0 {
			a.RecordFailedAttempt(from("203.0.113.66"), "alice")
		} else {
			b.RecordFailedAttempt(from("203.0.113.66"), "alice")
		}
	}
	if err := a.CheckLockout(from("203.0.113.66"), "alice"); err == nil {
		t.Fatal("failures split across replicas did not lock")
	}
}

// With Redis down, lockout keeps working from memory instead of failing open.
func TestLockoutDoesNotFailOpenWhenRedisIsDown(t *testing.T) {
	s, mr := newLockout(t)
	mr.Close()
	for i := 0; i < MaxFailedAttempts; i++ {
		s.RecordFailedAttempt(from("203.0.113.66"), "alice")
	}
	if err := s.CheckLockout(from("203.0.113.66"), "alice"); err == nil {
		t.Fatal("lockout failed open with Redis down")
	}
}

// Without Redis at all, lockout still works (one replica).
func TestLockoutWithoutRedis(t *testing.T) {
	s := NewLockoutService(nil)
	for i := 0; i < MaxFailedAttempts; i++ {
		s.RecordFailedAttempt(from("203.0.113.66"), "alice")
	}
	if err := s.CheckLockout(from("203.0.113.66"), "alice"); err == nil {
		t.Fatal("no lockout without Redis")
	}
}
