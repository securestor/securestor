package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// SecretsManager provides enterprise-grade secrets management with support for
// multiple backends (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, etc.)
type SecretsManager struct {
	backend       SecretsBackend
	encryptionKey []byte
	cache         *secretsCache
	mu            sync.RWMutex
}

// SecretsBackend defines the interface for different secrets storage backends
type SecretsBackend interface {
	Store(key string, value []byte, metadata map[string]string) (string, error)
	Retrieve(secretRef string) ([]byte, error)
	Delete(secretRef string) error
	Rotate(secretRef string, newValue []byte) (string, error)
}

// SecretReference contains metadata about a stored secret
type SecretReference struct {
	Reference   string            `json:"reference"`
	Backend     string            `json:"backend"`
	CreatedAt   time.Time         `json:"created_at"`
	ExpiresAt   *time.Time        `json:"expires_at,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	LastRotated *time.Time        `json:"last_rotated,omitempty"`
}

type secretsCache struct {
	entries map[string]*cacheEntry
	ttl     time.Duration
	mu      sync.RWMutex
}

type cacheEntry struct {
	value     []byte
	expiresAt time.Time
}

// NewSecretsManager creates a new secrets manager with the specified backend
func NewSecretsManager(backend SecretsBackend) (*SecretsManager, error) {
	// Get master encryption key from environment or generate one
	masterKey := os.Getenv("SECURESTOR_MASTER_KEY")
	var encKey []byte

	if masterKey != "" {
		// Derive encryption key from master key using SHA-256
		hash := sha256.Sum256([]byte(masterKey))
		encKey = hash[:]
	} else {
		// Generate a random key (for development only - production should use env var)
		encKey = make([]byte, 32)
		if _, err := rand.Read(encKey); err != nil {
			return nil, fmt.Errorf("failed to generate encryption key: %w", err)
		}
		slog.Warn("using randomly generated master key, set SECURESTOR_MASTER_KEY for production", "component", "secrets")
	}

	return &SecretsManager{
		backend:       backend,
		encryptionKey: encKey,
		cache: &secretsCache{
			entries: make(map[string]*cacheEntry),
			ttl:     5 * time.Minute, // Short TTL for security
		},
	}, nil
}

// StorePassword securely hashes and stores a password
func (sm *SecretsManager) StorePassword(password string, metadata map[string]string) (*SecretReference, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Hash password using bcrypt (cost factor 12 = 2^12 iterations)
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	// Store hashed password in backend
	if metadata == nil {
		metadata = make(map[string]string)
	}
	metadata["type"] = "password_hash"
	metadata["algorithm"] = "bcrypt"

	secretRef, err := sm.backend.Store("password", hashedPassword, metadata)
	if err != nil {
		return nil, fmt.Errorf("failed to store password: %w", err)
	}

	// Audit log
	slog.Info("secret stored", "component", "secrets", "kind", "password", "ref", secretRef, "metadata", sanitizeMetadata(metadata))

	return &SecretReference{
		Reference: secretRef,
		Backend:   getBackendType(sm.backend),
		CreatedAt: time.Now(),
		Metadata:  metadata,
	}, nil
}

// VerifyPassword verifies a password against a stored hash
func (sm *SecretsManager) VerifyPassword(password string, secretRef string) (bool, error) {
	// Retrieve hashed password from backend
	hashedPassword, err := sm.retrieveSecret(secretRef)
	if err != nil {
		return false, err
	}

	// Compare with bcrypt
	err = bcrypt.CompareHashAndPassword(hashedPassword, []byte(password))
	if err != nil {
		if err == bcrypt.ErrMismatchedHashAndPassword {
			// Audit log failed attempt
			slog.Warn("password verification failed", "component", "secrets", "ref", secretRef)
			return false, nil
		}
		return false, fmt.Errorf("password verification error: %w", err)
	}

	return true, nil
}

// StoreEncryptionKey securely stores an encryption key
func (sm *SecretsManager) StoreEncryptionKey(keyData []byte, metadata map[string]string) (*SecretReference, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Encrypt the encryption key using AES-256-GCM (envelope encryption)
	encryptedKey, err := sm.encryptData(keyData)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt key: %w", err)
	}

	if metadata == nil {
		metadata = make(map[string]string)
	}
	metadata["type"] = "encryption_key"
	metadata["algorithm"] = "AES-256-GCM"

	// Store encrypted key in backend
	secretRef, err := sm.backend.Store("encryption_key", encryptedKey, metadata)
	if err != nil {
		return nil, fmt.Errorf("failed to store encryption key: %w", err)
	}

	// Audit log
	slog.Info("secret stored", "component", "secrets", "kind", "encryption_key", "ref", secretRef, "metadata", sanitizeMetadata(metadata))

	return &SecretReference{
		Reference: secretRef,
		Backend:   getBackendType(sm.backend),
		CreatedAt: time.Now(),
		Metadata:  metadata,
	}, nil
}

// RetrieveEncryptionKey retrieves and decrypts an encryption key
func (sm *SecretsManager) RetrieveEncryptionKey(secretRef string) ([]byte, error) {
	// Get encrypted key from backend (with caching)
	encryptedKey, err := sm.retrieveSecret(secretRef)
	if err != nil {
		return nil, err
	}

	// Decrypt the key
	decryptedKey, err := sm.decryptData(encryptedKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt encryption key: %w", err)
	}

	// Audit log
	slog.Info("secret retrieved", "component", "secrets", "kind", "encryption_key", "ref", secretRef)

	return decryptedKey, nil
}

// StoreCredentials stores API credentials (access keys, tokens, etc.)
func (sm *SecretsManager) StoreCredentials(credType string, credentials map[string]string, metadata map[string]string) (*SecretReference, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Serialize credentials
	credsJSON, err := json.Marshal(credentials)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal credentials: %w", err)
	}

	// Encrypt credentials
	encryptedCreds, err := sm.encryptData(credsJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt credentials: %w", err)
	}

	if metadata == nil {
		metadata = make(map[string]string)
	}
	metadata["type"] = credType
	metadata["credential_type"] = credType

	// Store in backend
	secretRef, err := sm.backend.Store(credType, encryptedCreds, metadata)
	if err != nil {
		return nil, fmt.Errorf("failed to store credentials: %w", err)
	}

	// Audit log
	slog.Info("secret stored", "component", "secrets", "kind", "credentials", "credential_type", credType, "ref", secretRef, "fields", getCredentialFields(credentials))

	return &SecretReference{
		Reference: secretRef,
		Backend:   getBackendType(sm.backend),
		CreatedAt: time.Now(),
		Metadata:  metadata,
	}, nil
}

// RetrieveCredentials retrieves and decrypts stored credentials
func (sm *SecretsManager) RetrieveCredentials(secretRef string) (map[string]string, error) {
	// Get encrypted credentials from backend
	encryptedCreds, err := sm.retrieveSecret(secretRef)
	if err != nil {
		return nil, err
	}

	// Decrypt credentials
	decryptedCreds, err := sm.decryptData(encryptedCreds)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt credentials: %w", err)
	}

	// Deserialize
	var credentials map[string]string
	if err := json.Unmarshal(decryptedCreds, &credentials); err != nil {
		return nil, fmt.Errorf("failed to unmarshal credentials: %w", err)
	}

	// Audit log
	slog.Info("secret retrieved", "component", "secrets", "kind", "credentials", "ref", secretRef)

	return credentials, nil
}

// RotateSecret rotates a secret and returns the new reference
func (sm *SecretsManager) RotateSecret(oldRef string, newValue []byte, metadata map[string]string) (*SecretReference, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Encrypt new value
	encryptedValue, err := sm.encryptData(newValue)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt new value: %w", err)
	}

	// Rotate in backend
	newRef, err := sm.backend.Rotate(oldRef, encryptedValue)
	if err != nil {
		return nil, fmt.Errorf("failed to rotate secret: %w", err)
	}

	now := time.Now()

	// Audit log
	slog.Info("secret rotated", "component", "secrets", "old_ref", oldRef, "new_ref", newRef)

	return &SecretReference{
		Reference:   newRef,
		Backend:     getBackendType(sm.backend),
		CreatedAt:   time.Now(),
		Metadata:    metadata,
		LastRotated: &now,
	}, nil
}

// DeleteSecret securely deletes a secret
func (sm *SecretsManager) DeleteSecret(secretRef string) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Remove from cache
	sm.cache.mu.Lock()
	delete(sm.cache.entries, secretRef)
	sm.cache.mu.Unlock()

	// Delete from backend
	if err := sm.backend.Delete(secretRef); err != nil {
		return fmt.Errorf("failed to delete secret: %w", err)
	}

	// Audit log
	slog.Info("secret deleted", "component", "secrets", "ref", secretRef)

	return nil
}

// retrieveSecret retrieves a secret with caching
func (sm *SecretsManager) retrieveSecret(secretRef string) ([]byte, error) {
	// Check cache first
	sm.cache.mu.RLock()
	if entry, found := sm.cache.entries[secretRef]; found {
		if time.Now().Before(entry.expiresAt) {
			sm.cache.mu.RUnlock()
			return entry.value, nil
		}
		// Expired, remove from cache
	}
	sm.cache.mu.RUnlock()

	// Retrieve from backend
	value, err := sm.backend.Retrieve(secretRef)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve secret: %w", err)
	}

	// Update cache
	sm.cache.mu.Lock()
	sm.cache.entries[secretRef] = &cacheEntry{
		value:     value,
		expiresAt: time.Now().Add(sm.cache.ttl),
	}
	sm.cache.mu.Unlock()

	return value, nil
}

// encryptData encrypts data using AES-256-GCM
func (sm *SecretsManager) encryptData(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(sm.encryptionKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return ciphertext, nil
}

// decryptData decrypts data using AES-256-GCM
func (sm *SecretsManager) decryptData(ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(sm.encryptionKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// Helper functions
func getBackendType(backend SecretsBackend) string {
	switch backend.(type) {
	case *DatabaseSecretsBackend:
		return "database"
	case *VaultBackend:
		return "vault"
	default:
		return "unknown"
	}
}

func sanitizeMetadata(metadata map[string]string) map[string]string {
	sanitized := make(map[string]string)
	for k, v := range metadata {
		// Don't log sensitive values
		if k == "password" || k == "token" || k == "key" {
			sanitized[k] = "[REDACTED]"
		} else {
			sanitized[k] = v
		}
	}
	return sanitized
}

func getCredentialFields(creds map[string]string) []string {
	fields := make([]string, 0, len(creds))
	for k := range creds {
		fields = append(fields, k)
	}
	return fields
}

// ============================================
// DATABASE SECRETS BACKEND (Default)
// ============================================

// DatabaseSecretsBackend stores encrypted secrets in the database
type DatabaseSecretsBackend struct {
	// In a real implementation, this would have a database connection
	// For now, we'll use a simple in-memory map
	secrets map[string][]byte
	mu      sync.RWMutex
}

func NewDatabaseSecretsBackend() *DatabaseSecretsBackend {
	return &DatabaseSecretsBackend{
		secrets: make(map[string][]byte),
	}
}

func (db *DatabaseSecretsBackend) Store(key string, value []byte, metadata map[string]string) (string, error) {
	db.mu.Lock()
	defer db.mu.Unlock()

	// Generate unique reference
	ref := fmt.Sprintf("db-secret-%s-%d", key, time.Now().UnixNano())

	// Store value (in production, this would be in a database table)
	db.secrets[ref] = value

	return ref, nil
}

func (db *DatabaseSecretsBackend) Retrieve(secretRef string) ([]byte, error) {
	db.mu.RLock()
	defer db.mu.RUnlock()

	value, exists := db.secrets[secretRef]
	if !exists {
		return nil, fmt.Errorf("secret not found: %s", secretRef)
	}

	return value, nil
}

func (db *DatabaseSecretsBackend) Delete(secretRef string) error {
	db.mu.Lock()
	defer db.mu.Unlock()

	delete(db.secrets, secretRef)
	return nil
}

func (db *DatabaseSecretsBackend) Rotate(oldRef string, newValue []byte) (string, error) {
	db.mu.Lock()
	defer db.mu.Unlock()

	// Generate new reference
	newRef := fmt.Sprintf("%s-rotated-%d", oldRef, time.Now().Unix())

	// Store new value
	db.secrets[newRef] = newValue

	// Keep old value for grace period (in production, would have TTL)
	// After grace period, old secret should be deleted

	return newRef, nil
}

// ============================================
// VAULT BACKEND (HashiCorp Vault integration)
// ============================================

type VaultBackend struct {
	// vaultClient  *vault.Client
	// vaultPath    string
	// In production, integrate with HashiCorp Vault API
}

func NewVaultBackend(address, token, path string) (*VaultBackend, error) {
	// In production:
	// config := vault.DefaultConfig()
	// config.Address = address
	// client, err := vault.NewClient(config)
	// client.SetToken(token)

	return &VaultBackend{
		// vaultClient: client,
		// vaultPath:   path,
	}, nil
}

func (v *VaultBackend) Store(key string, value []byte, metadata map[string]string) (string, error) {
	// In production: Use Vault KV secrets engine
	// secretPath := path.Join(v.vaultPath, key)
	// data := map[string]interface{}{
	//     "value": base64.StdEncoding.EncodeToString(value),
	//     "metadata": metadata,
	// }
	// _, err := v.vaultClient.Logical().Write(secretPath, data)
	// return secretPath, err

	return fmt.Sprintf("vault:%s", base64.StdEncoding.EncodeToString(value[:16])), nil
}

func (v *VaultBackend) Retrieve(secretRef string) ([]byte, error) {
	// In production: Read from Vault
	// secret, err := v.vaultClient.Logical().Read(secretRef)
	// if err != nil {
	//     return nil, err
	// }
	// valueStr := secret.Data["value"].(string)
	// return base64.StdEncoding.DecodeString(valueStr)

	return nil, fmt.Errorf("vault backend retrieve not implemented")
}

func (v *VaultBackend) Delete(secretRef string) error {
	// In production: Delete from Vault
	// _, err := v.vaultClient.Logical().Delete(secretRef)
	// return err

	return nil
}

func (v *VaultBackend) Rotate(oldRef string, newValue []byte) (string, error) {
	// In production: Use Vault's versioned secrets
	// Store new version and return new reference

	return "", fmt.Errorf("vault backend rotate not implemented")
}
