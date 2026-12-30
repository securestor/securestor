package encrypt

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// TenantMasterKey represents a tenant's master encryption key
type TenantMasterKey struct {
	ID           uuid.UUID
	TenantID     uuid.UUID
	EncryptedKey []byte
	KMSKeyID     string
	KeyVersion   int
	IsActive     bool
	CreatedAt    time.Time
	RotatedAt    *time.Time
	CreatedBy    uuid.UUID
}

// TMKService manages tenant master keys
type TMKService struct {
	db        *sql.DB
	kmsClient KMSClient
	keyCache  *KeyCache
}

// NewTMKService creates a new tenant master key service
func NewTMKService(db *sql.DB, kmsClient KMSClient) *TMKService {
	return &TMKService{
		db:        db,
		kmsClient: kmsClient,
		keyCache:  NewKeyCache(300), // 5 minutes in seconds
	}
}

// errNoTMK means that a tenant has no active master key.
var errNoTMK = errors.New("no active TMK found")

// EnsureTMK makes sure that the tenant has a usable master key and creates it
// on first use. Several requests, also on different servers, can be the first
// at the same time: the key that is stored first is the one for all of them.
func (s *TMKService) EnsureTMK(ctx context.Context, tenantID, createdBy uuid.UUID, kmsKeyID string) error {
	_, err := s.GetActiveTMK(ctx, tenantID)
	if !errors.Is(err, errNoTMK) {
		return err // nil, or a key that exists but cannot be read
	}
	created, err := s.createTMK(ctx, tenantID, createdBy, kmsKeyID)
	if err != nil || created {
		return err
	}
	_, err = s.GetActiveTMK(ctx, tenantID)
	return err
}

// createTMK generates and stores the tenant's master key. It returns false,
// and forgets the key it generated, if the tenant has one already.
func (s *TMKService) createTMK(ctx context.Context, tenantID, createdBy uuid.UUID, kmsKeyID string) (bool, error) {
	// Generate random 32-byte TMK
	tmkPlaintext := make([]byte, 32)
	if _, err := rand.Read(tmkPlaintext); err != nil {
		return false, fmt.Errorf("failed to generate TMK: %w", err)
	}

	defer zeroBytes(tmkPlaintext)

	// Encrypt TMK with KMS
	encryptedTMK, err := s.kmsClient.Encrypt(kmsKeyID, tmkPlaintext)
	if err != nil {
		return false, fmt.Errorf("failed to encrypt TMK with KMS: %w", err)
	}

	// Store encrypted TMK in database
	tmk := &TenantMasterKey{
		ID:           uuid.New(),
		TenantID:     tenantID,
		EncryptedKey: encryptedTMK,
		KMSKeyID:     kmsKeyID,
		KeyVersion:   1,
		IsActive:     true,
		CreatedAt:    time.Now(),
		CreatedBy:    createdBy,
	}

	query := `
		INSERT INTO tenant_master_keys 
		(id, tenant_id, encrypted_key, kms_key_id, key_version, is_active, created_at, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id) DO NOTHING
	`

	// Use sql.NullString to properly handle nil UUID
	var createdByParam interface{}
	if createdBy == uuid.Nil {
		createdByParam = nil
	} else {
		createdByParam = createdBy
	}

	res, err := s.db.ExecContext(ctx, query,
		tmk.ID, tmk.TenantID, tmk.EncryptedKey, tmk.KMSKeyID,
		tmk.KeyVersion, tmk.IsActive, tmk.CreatedAt, createdByParam,
	)
	if err != nil {
		return false, fmt.Errorf("failed to store TMK: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, fmt.Errorf("failed to store TMK: %w", err)
	} else if n == 0 {
		return false, nil // another request was first; its key counts, not this one
	}

	// Cache the decrypted TMK
	cacheKey := fmt.Sprintf("tmk:%s:v%d", tenantID.String(), tmk.KeyVersion)
	s.keyCache.Set(cacheKey, tmkPlaintext)

	// Log TMK creation to audit log
	s.logKeyAudit(ctx, tenantID, createdBy, "TMK", tmk.ID.String(), "generate", true, nil, 0)

	return true, nil
}

// GetActiveTMK retrieves the active TMK for a tenant
func (s *TMKService) GetActiveTMK(ctx context.Context, tenantID uuid.UUID) ([]byte, error) {
	// Check cache first
	var tmkVersion int
	cacheKey := ""

	// Query database for active TMK metadata
	query := `
		SELECT id, encrypted_key, kms_key_id, key_version 
		FROM tenant_master_keys 
		WHERE tenant_id = $1 AND is_active = true
		LIMIT 1
	`

	var tmkID uuid.UUID
	var encryptedKey []byte
	var kmsKeyID string

	err := s.db.QueryRowContext(ctx, query, tenantID).Scan(
		&tmkID, &encryptedKey, &kmsKeyID, &tmkVersion,
	)

	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("%w for tenant %s", errNoTMK, tenantID)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query TMK: %w", err)
	}

	// Check cache with version
	cacheKey = fmt.Sprintf("tmk:%s:v%d", tenantID.String(), tmkVersion)
	if cachedKey, found := s.keyCache.Get(cacheKey); found {
		s.logKeyAudit(ctx, tenantID, uuid.Nil, "TMK", tmkID.String(), "access", true, nil, 0)
		return cachedKey, nil
	}

	// Decrypt TMK with KMS
	startTime := time.Now()
	tmkPlaintext, err := s.kmsClient.Decrypt(kmsKeyID, encryptedKey)
	duration := int(time.Since(startTime).Milliseconds())

	if err != nil {
		s.logKeyAudit(ctx, tenantID, uuid.Nil, "TMK", tmkID.String(), "decrypt", false, err, duration)
		return nil, fmt.Errorf("failed to decrypt TMK: %w", err)
	}

	// Cache decrypted TMK
	s.keyCache.Set(cacheKey, tmkPlaintext)

	// Log successful decryption
	s.logKeyAudit(ctx, tenantID, uuid.Nil, "TMK", tmkID.String(), "decrypt", true, nil, duration)

	return tmkPlaintext, nil
}

// logKeyAudit logs key operations to audit log
func (s *TMKService) logKeyAudit(ctx context.Context, tenantID, userID uuid.UUID, keyType, keyID, operation string, success bool, err error, durationMS int) {
	var errorMsg *string
	if err != nil {
		msg := err.Error()
		errorMsg = &msg
	}

	var userIDPtr *uuid.UUID
	if userID != uuid.Nil {
		userIDPtr = &userID
	}

	query := `
		INSERT INTO key_audit_log 
		(tenant_id, user_id, key_type, key_id, operation, success, error_message, duration_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`

	// Fire and forget - don't block on audit logging
	go func() {
		_, _ = s.db.ExecContext(ctx, query,
			tenantID, userIDPtr, keyType, keyID, operation, success, errorMsg, durationMS,
		)
	}()
}
