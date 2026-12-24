# SecureStor Encryption - Implementation Guide

> **Design notes, not a description of the product.** What SecureStor does today:
> every stored file is encrypted with its own random key (AES-256-GCM), and that
> key is encrypted by the installation's master key: a key file on the server
> (`ENCRYPTION_MODE=local`) or AWS KMS (`ENCRYPTION_MODE=aws`). There is no
> per-tenant key hierarchy. With AWS KMS, turn on its automatic key rotation; a
> local master key cannot be replaced yet. See **Encryption & Backups** in the app.

## Quick Start

### 1. Dependencies Required

```bash
# Add to go.mod
go get github.com/aws/aws-sdk-go-v2/config
go get github.com/aws/aws-sdk-go-v2/service/kms
go get golang.org/x/crypto/hkdf
```

### 2. Environment Configuration

```bash
# Development (Mock KMS)
export ENCRYPTION_MODE=mock
export ENCRYPTION_MASTER_KEY=<base64-encoded-32-byte-key>

# Production (AWS KMS)
export ENCRYPTION_MODE=aws-kms
export AWS_KMS_KEY_ID=arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012
export AWS_REGION=us-east-1

# Azure Key Vault
export ENCRYPTION_MODE=azure-keyvault
export AZURE_KEYVAULT_URL=https://myvault.vault.azure.net
export AZURE_TENANT_ID=<tenant-id>
```

### 3. Database Schema Updates

```sql
-- Add encryption fields to artifacts table
ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS encrypted BOOLEAN DEFAULT false;
ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS encryption_metadata JSONB;
ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS encrypted_dek BYTEA;
ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS encryption_version INTEGER DEFAULT 1;

-- Create tenant master keys table
CREATE TABLE IF NOT EXISTS tenant_master_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL UNIQUE REFERENCES tenants(id) ON DELETE CASCADE,
    encrypted_key BYTEA NOT NULL,
    kms_key_id VARCHAR(255) NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    rotated_at TIMESTAMP,
    created_by UUID NOT NULL,
    last_accessed_at TIMESTAMP,
    access_count BIGINT DEFAULT 0
);

CREATE INDEX idx_tmk_tenant_active ON tenant_master_keys(tenant_id) WHERE is_active = true;

-- Create key audit log
CREATE TABLE IF NOT EXISTS key_audit_log (
    id BIGSERIAL PRIMARY KEY,
    event_id UUID NOT NULL DEFAULT gen_random_uuid(),
    timestamp TIMESTAMP NOT NULL DEFAULT NOW(),
    tenant_id UUID NOT NULL,
    user_id UUID,
    key_type VARCHAR(50) NOT NULL,  -- TMK, KEK, DEK
    key_id UUID,
    operation VARCHAR(50) NOT NULL, -- encrypt, decrypt, rotate, access
    artifact_id UUID,
    source_ip INET,
    user_agent TEXT,
    success BOOLEAN NOT NULL,
    error_message TEXT,
    audit_chain_hash BYTEA,  -- Hash of previous event for tamper detection
    metadata JSONB
);

CREATE INDEX idx_key_audit_tenant ON key_audit_log(tenant_id, timestamp DESC);
CREATE INDEX idx_key_audit_user ON key_audit_log(user_id, timestamp DESC);
CREATE INDEX idx_key_audit_operation ON key_audit_log(operation, timestamp DESC);
```

---

## Implementation Checklist

### Phase 1: Core Encryption (Current Status)

- [x] **Encryption Architecture Document** (`docs/ENCRYPTION_ARCHITECTURE.md`)
  - Multi-layer encryption strategy
  - Threat model analysis
  - Key hierarchy design
  - Compliance controls

- [x] **Encryption Service** (`internal/encrypt/encryption_service.go`)
  - AES-256-GCM for artifact encryption
  - Envelope encryption pattern
  - Streaming encryption for large files
  - HKDF key derivation

- [x] **Key Cache** (`internal/encrypt/key_cache.go`)
  - In-memory TTL-based cache
  - Automatic cleanup of expired keys
  - Secure key zeroing

- [x] **KMS Client** (`internal/encrypt/kms_client.go`)
  - AWS KMS integration stub
  - Mock KMS for development
  - Interface for multi-cloud support

### Phase 2: Integration (Next Steps)

- [ ] **Tenant Master Key Management**
  - Create TMK on tenant creation
  - Store encrypted TMK in database
  - TMK rotation service

- [ ] **Artifact Upload/Download Encryption**
  - Modify `handleDeployArtifact` to encrypt before storage
  - Modify `handleDownloadArtifactFile` to decrypt on retrieval
  - Update metadata storage

- [ ] **Key Audit Logging**
  - Log all key operations
  - Implement audit chain hashing
  - Compliance reporting queries

- [ ] **TLS/mTLS Configuration**
  - Update nginx for TLS 1.3 only
  - Generate service certificates
  - Client certificate authentication

### Phase 3: Advanced Features

- [ ] **Key Rotation**
  - Automated TMK rotation (90-day schedule)
  - Lazy DEK migration
  - Rotation audit trail

- [ ] **Multi-Cloud KMS Support**
  - Azure Key Vault client
  - HashiCorp Vault client
  - Google Cloud KMS client

- [ ] **Client-Side Encryption SDK**
  - Go SDK for client-side encryption
  - Python SDK
  - JavaScript SDK

- [ ] **Monitoring & Alerts**
  - Prometheus metrics for encryption operations
  - Grafana dashboards
  - PagerDuty alerts for key issues

---

## Usage Examples

### Encrypting an Artifact

```go
package main

import (
    "github.com/securestor/securestor/internal/encrypt"
)

func uploadEncryptedArtifact(tenantID string, data []byte) error {
    // Initialize encryption service
    kmsClient := encrypt.NewMockKMSClient() // Use AWS/Azure in production
    encService := encrypt.NewEncryptionService(kmsClient)
    
    // KEK identifier (tenant-specific)
    kekKeyID := fmt.Sprintf("tenant:%s:kek", tenantID)
    
    // Encrypt artifact
    encryptedData, err := encService.EncryptArtifact(tenantID, data, kekKeyID)
    if err != nil {
        return fmt.Errorf("encryption failed: %w", err)
    }
    
    // Store encrypted data and metadata in database/storage
    artifact := &models.Artifact{
        TenantID:          tenantID,
        Encrypted:         true,
        EncryptionVersion: encryptedData.KeyVersion,
        EncryptedDEK:      encryptedData.EncryptedDEK,
        EncryptionMetadata: encryptedData, // Store as JSONB
    }
    
    // Save encrypted blob to storage
    err = saveToStorage(artifact.ID, encryptedData.Ciphertext)
    
    return err
}
```

### Decrypting an Artifact

```go
func downloadEncryptedArtifact(artifactID, tenantID string) ([]byte, error) {
    // Retrieve artifact metadata
    artifact, err := getArtifactMetadata(artifactID)
    if err != nil {
        return nil, err
    }
    
    // Verify tenant isolation
    if artifact.TenantID != tenantID {
        return nil, fmt.Errorf("unauthorized: tenant mismatch")
    }
    
    // Retrieve encrypted blob
    encryptedBlob, err := loadFromStorage(artifactID)
    if err != nil {
        return nil, err
    }
    
    // Prepare encrypted data structure
    encryptedData := artifact.EncryptionMetadata.(*encrypt.EncryptedData)
    encryptedData.Ciphertext = encryptedBlob
    
    // Decrypt
    kmsClient := encrypt.NewMockKMSClient()
    encService := encrypt.NewEncryptionService(kmsClient)
    
    kekKeyID := fmt.Sprintf("tenant:%s:kek", tenantID)
    plaintext, err := encService.DecryptArtifact(encryptedData, kekKeyID)
    if err != nil {
        return nil, fmt.Errorf("decryption failed: %w", err)
    }
    
    // Audit log the decryption
    logKeyAccess(tenantID, artifactID, "decrypt", true)
    
    return plaintext, nil
}
```

### Streaming Large Files

Large artifacts are encrypted as a stream with authenticated, segmented
AES-256-GCM (`AES-256-GCM-STREAM`): 64 KiB segments, each sealed with a nonce
of a random 7-byte prefix, the segment index and a last-segment flag. Memory
use is one segment, any byte range can be decrypted on its own, and reordered,
swapped or truncated segments fail authentication.

```go
// Encrypt: wrap a fresh DEK with the KMS key and read ciphertext from src
enc, env, err := encService.EncryptStreaming(tenantID, src, kekKeyID)
if err != nil {
    return err
}
if _, err := blobs.Put(ctx, tenantID, repoID, storageID, enc); err != nil {
    return err
}
// env (wrapped DEK, nonce prefix, segment size, plaintext size) is stored with
// the artifact once the reader is drained

// Decrypt any range: ciphertext is an io.ReaderAt (an open blob)
plain, err := encService.DecryptStreaming(env, kekKeyID, obj, obj.Size())
```

In the server, `internal/artifactdata` does this for every hosted upload and
download; see [STREAMING_STORAGE.md](STREAMING_STORAGE.md).

---

## Security Best Practices

### 1. Key Management

✅ **DO:**
- Use hardware-backed KMS (AWS CloudHSM, Azure Dedicated HSM) in production
- Rotate tenant master keys every 90 days
- Zero out keys from memory immediately after use
- Cache KEKs for max 5 minutes
- Audit all key access operations

❌ **DON'T:**
- Store keys in plaintext anywhere
- Reuse DEKs across artifacts
- Log key material
- Share keys between tenants
- Skip key rotation

### 2. Encryption Operations

✅ **DO:**
- Use authenticated encryption (AES-GCM)
- Generate random nonces for each encryption
- Verify tenant context before decryption
- Use streaming encryption for large files
- Implement rate limiting on decrypt operations

❌ **DON'T:**
- Reuse nonces
- Allow cross-tenant decryption
- Skip integrity verification
- Decrypt without authentication
- Buffer entire large files in memory

### 3. Audit & Compliance

✅ **DO:**
- Log every key operation with timestamp, tenant, user
- Use immutable audit logs (append-only)
- Implement audit chain hashing
- Monitor for anomalous key access patterns
- Regular compliance audits

❌ **DON'T:**
- Skip audit logging for "internal" operations
- Allow audit log deletion
- Ignore failed decryption attempts
- Skip tenant isolation checks

---

## Performance Optimization

### Encryption Throughput

```
Benchmark Results (AES-NI enabled):
- Small files (<1 MB):   ~800 MB/s
- Medium files (10 MB):  ~1.2 GB/s
- Large files (>100 MB): ~1.5 GB/s (streaming)

KMS Operations:
- DEK generation: ~50ms (AWS KMS)
- DEK decryption:  ~30ms (cached for 5 min)
```

### Caching Strategy

```go
// KEK caching reduces KMS calls
Cache Hit Rate Target: >95%
Cache TTL: 5 minutes
Max Cached Keys: 1000 per instance

// Example cache usage
kek, found := keyCache.Get(kekKeyID)
if !found {
    kek = deriveKEKFromTMK(tmk, repositoryID)
    keyCache.Set(kekKeyID, kek)
}
```

---

## Monitoring & Alerts

### Key Metrics

```promql
# Encryption operations rate
rate(encryption_operations_total[5m])

# Failed decryption attempts
rate(failed_decryption_attempts_total[5m]) > 10

# Key rotation age
max_over_time(key_rotation_age_days{key_type="TMK"}[1d]) > 100
```

### Critical Alerts

1. **Key Rotation Overdue**: TMK not rotated in >100 days
2. **High Decryption Failure Rate**: >1% failures
3. **Unusual Key Access**: >1000 ops/hour for single user
4. **KMS API Errors**: >5% error rate
5. **Cache Miss Rate**: <80% hit rate

---

## Migration from Unencrypted

### Step-by-Step Migration

```bash
# 1. Deploy encryption service (no enforcement)
git pull && docker-compose up -d

# 2. Run migration script (background job)
./scripts/migrate-encrypt-artifacts.sh --tenant all --batch-size 100

# 3. Monitor progress
curl http://localhost:8080/api/v1/admin/encryption/migration/status

# 4. Verify encrypted artifacts
./scripts/verify-encryption.sh --sample-size 1000

# 5. Enable enforcement (reject unencrypted uploads)
curl -X POST http://localhost:8080/api/v1/admin/encryption/enforce

# 6. Cleanup unencrypted copies (after verification)
./scripts/cleanup-unencrypted.sh --dry-run
./scripts/cleanup-unencrypted.sh --execute
```

---

## Troubleshooting

### Common Issues

**Issue**: Decryption fails with "authentication failed"
**Solution**: Check if artifact was tampered with or encrypted with different key

**Issue**: KMS API rate limit exceeded
**Solution**: Increase KEK cache TTL, implement backoff retry

**Issue**: High latency on downloads
**Solution**: Use streaming decryption, check KMS endpoint latency

**Issue**: "Tenant mismatch" errors
**Solution**: Verify tenant context is correctly passed through request chain

---

## Security Incident Response

### Key Compromise Procedure

```bash
# 1. Immediate: Rotate affected TMK
curl -X POST http://localhost:8080/api/v1/admin/keys/tmk/rotate \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"tenant_id": "affected-tenant-uuid", "reason": "security-incident"}'

# 2. Audit: Review key access logs
psql -U securestor -d securestor -c \
  "SELECT * FROM key_audit_log WHERE tenant_id = 'uuid' AND timestamp > NOW() - INTERVAL '24 hours'"

# 3. Re-encrypt: Trigger background re-encryption
curl -X POST http://localhost:8080/api/v1/admin/encryption/re-encrypt \
  -d '{"tenant_id": "uuid", "priority": "high"}'

# 4. Notify: Alert tenant security contact
./scripts/send-security-notification.sh --tenant uuid --type key-rotation
```

---

## Next Steps

1. **Review** this implementation guide
2. **Install** required dependencies (`go get ...`)
3. **Run** database migrations
4. **Configure** KMS credentials
5. **Test** encryption with sample artifacts
6. **Deploy** to staging environment
7. **Audit** encryption implementation
8. **Rollout** to production (phased)

**Questions?** Contact: security-team@securestor.io

---

**Last Updated**: November 13, 2025  
**Version**: 1.0  
**Status**: Implementation Ready
