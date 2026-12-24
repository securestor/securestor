package auth

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setupTestRedis(t *testing.T) (*redis.Client, *miniredis.Miniredis) {
	// Create mini redis server for testing
	mr, err := miniredis.Run()
	require.NoError(t, err)

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})

	return client, mr
}

func TestLockoutService_CheckLockout_NotLocked(t *testing.T) {
	redisClient, mr := setupTestRedis(t)
	defer mr.Close()

	service := NewLockoutService(redisClient)
	ctx := context.Background()

	err := service.CheckLockout(ctx, "testuser")
	assert.NoError(t, err, "Should not be locked initially")
}

func TestLockoutService_RecordFailedAttempt(t *testing.T) {
	redisClient, mr := setupTestRedis(t)
	defer mr.Close()

	service := NewLockoutService(redisClient)
	ctx := context.Background()
	identifier := "testuser"

	// Record first attempt
	err := service.RecordFailedAttempt(ctx, identifier)
	assert.NoError(t, err)

	// Should not be locked after 1 attempt
	err = service.CheckLockout(ctx, identifier)
	assert.NoError(t, err)
}

func TestLockoutService_LockoutAfterMaxAttempts(t *testing.T) {
	redisClient, mr := setupTestRedis(t)
	defer mr.Close()

	service := NewLockoutService(redisClient)
	ctx := context.Background()
	identifier := "testuser"

	// Record max failed attempts
	for i := 0; i < MaxFailedAttempts-1; i++ {
		err := service.RecordFailedAttempt(ctx, identifier)
		require.NoError(t, err)
	}

	// Last attempt should trigger lockout
	err := service.RecordFailedAttempt(ctx, identifier)
	assert.Error(t, err, "RecordFailedAttempt should return error when locking")

	// Should now be locked
	err = service.CheckLockout(ctx, identifier)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "temporarily locked")
}

func TestLockoutService_GetLockoutStatus_Locked(t *testing.T) {
	redisClient, mr := setupTestRedis(t)
	defer mr.Close()

	service := NewLockoutService(redisClient)
	ctx := context.Background()
	identifier := "testuser"

	// Lock the account
	for i := 0; i < MaxFailedAttempts; i++ {
		service.RecordFailedAttempt(ctx, identifier)
	}

	// Get status
	status, err := service.GetLockoutStatus(ctx, identifier)
	require.NoError(t, err)
	assert.True(t, status.IsLocked)
	assert.Equal(t, int64(0), status.FailedAttempts)
	assert.True(t, status.RemainingTime > 0)
}

func TestLockoutService_GetLockoutStatus_NotLocked(t *testing.T) {
	redisClient, mr := setupTestRedis(t)
	defer mr.Close()

	service := NewLockoutService(redisClient)
	ctx := context.Background()
	identifier := "testuser"

	// Record some attempts (but not max)
	for i := 0; i < 3; i++ {
		service.RecordFailedAttempt(ctx, identifier)
	}

	// Get status
	status, err := service.GetLockoutStatus(ctx, identifier)
	require.NoError(t, err)
	assert.False(t, status.IsLocked)
	assert.Equal(t, int64(3), status.FailedAttempts)
	assert.Equal(t, time.Duration(0), status.RemainingTime)
}

func TestLockoutService_ClearAttempts(t *testing.T) {
	redisClient, mr := setupTestRedis(t)
	defer mr.Close()

	service := NewLockoutService(redisClient)
	ctx := context.Background()
	identifier := "testuser"

	// Record some attempts
	for i := 0; i < 3; i++ {
		service.RecordFailedAttempt(ctx, identifier)
	}

	// Clear attempts
	service.ClearAttempts(ctx, identifier)

	// Status should show zero attempts
	status, err := service.GetLockoutStatus(ctx, identifier)
	require.NoError(t, err)
	assert.Equal(t, int64(0), status.FailedAttempts)
}

func TestLockoutService_UnlockAccount(t *testing.T) {
	redisClient, mr := setupTestRedis(t)
	defer mr.Close()

	service := NewLockoutService(redisClient)
	ctx := context.Background()
	identifier := "testuser"

	// Lock the account
	for i := 0; i < MaxFailedAttempts; i++ {
		service.RecordFailedAttempt(ctx, identifier)
	}

	// Verify locked
	err := service.CheckLockout(ctx, identifier)
	assert.Error(t, err)

	// Unlock
	err = service.UnlockAccount(ctx, identifier)
	assert.NoError(t, err)

	// Should no longer be locked
	err = service.CheckLockout(ctx, identifier)
	assert.NoError(t, err)

	// Attempts should be cleared
	status, err := service.GetLockoutStatus(ctx, identifier)
	require.NoError(t, err)
	assert.False(t, status.IsLocked)
	assert.Equal(t, int64(0), status.FailedAttempts)
}

func TestLockoutService_LockoutExpiration(t *testing.T) {
	redisClient, mr := setupTestRedis(t)
	defer mr.Close()

	service := NewLockoutService(redisClient)
	ctx := context.Background()
	identifier := "testuser"

	// Lock the account
	for i := 0; i < MaxFailedAttempts; i++ {
		service.RecordFailedAttempt(ctx, identifier)
	}

	// Verify locked
	err := service.CheckLockout(ctx, identifier)
	assert.Error(t, err)

	// Fast-forward time in miniredis
	mr.FastForward(LockoutDuration + time.Second)

	// Should no longer be locked (TTL expired)
	err = service.CheckLockout(ctx, identifier)
	assert.NoError(t, err, "Lockout should have expired")
}

func TestLockoutService_ConcurrentRequests(t *testing.T) {
	redisClient, mr := setupTestRedis(t)
	defer mr.Close()

	service := NewLockoutService(redisClient)
	ctx := context.Background()
	identifier := "testuser"

	// Simulate concurrent failed login attempts
	done := make(chan bool, 10)
	for i := 0; i < 10; i++ {
		go func() {
			service.RecordFailedAttempt(ctx, identifier)
			done <- true
		}()
	}

	// Wait for all goroutines
	for i := 0; i < 10; i++ {
		<-done
	}

	// Should be locked
	err := service.CheckLockout(ctx, identifier)
	assert.Error(t, err)

	// Get status
	status, err := service.GetLockoutStatus(ctx, identifier)
	require.NoError(t, err)
	assert.True(t, status.IsLocked)
	assert.GreaterOrEqual(t, status.FailedAttempts, int64(0))
}
