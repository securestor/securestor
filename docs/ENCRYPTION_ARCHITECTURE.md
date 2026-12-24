# SecureStor End-to-End Encryption Architecture

> **Design notes, not a description of the product.** What SecureStor does today:
> every stored file is encrypted with its own random key (AES-256-GCM), and that
> key is encrypted by the installation's master key: a key file on the server
> (`ENCRYPTION_MODE=local`) or AWS KMS (`ENCRYPTION_MODE=aws`). There is no
> per-tenant key hierarchy. With AWS KMS, turn on its automatic key rotation; a
> local master key cannot be replaced yet. See **Encryption & Backups** in the app.

## Threat Model

### Adversaries
1. **Storage Adversary**: Can read object storage buckets/disk
2. **Network Adversary**: May intercept network traffic
3. **Insider Threat**: Compromised service account with system access

### Security Goals
- **Confidentiality**: Data encrypted at rest and in transit
- **Integrity**: Tamper detection for all artifacts
- **Tenant Isolation**: Cryptographic separation between tenants
- **Auditability**: All key operations logged and traceable

---

## Encryption Architecture Overview

### Multi-Layer Encryption Strategy

```
┌─────────────────────────────────────────────────────────────┐
│                      CLIENT APPLICATION                      │
│  (Optional: Client-side encryption before upload)            │
└────────────────────────┬────────────────────────────────────┘
                         │ TLS 1.3
                         ▼
┌─────────────────────────────────────────────────────────────┐
│                   SECURESTOR API GATEWAY                     │
│  • mTLS Authentication                                       │
│  • API Key/JWT Validation                                    │
└────────────────────────┬────────────────────────────────────┘
                         │
                         ▼
┌─────────────────────────────────────────────────────────────┐
│                  ENCRYPTION SERVICE LAYER                    │
│                                                              │
│  ┌──────────────────────────────────────────────┐           │
│  │  ENVELOPE ENCRYPTION (per artifact)          │           │
│  │  • Generate unique DEK (Data Encryption Key) │           │
│  │  • Encrypt artifact with AES-256-GCM         │           │
│  │  • Encrypt DEK with Tenant KEK               │           │
│  │  • Store encrypted DEK in metadata           │           │
│  └──────────────────────────────────────────────┘           │
│                                                              │
│  ┌──────────────────────────────────────────────┐           │
│  │  KEY HIERARCHY                                │           │
│  │  KMS Root Key (AWS/Azure/Vault)              │           │
│  │    ↓                                          │           │
│  │  Tenant Master Key (TMK) - per tenant        │           │
│  │    ↓                                          │           │
│  │  Key Encryption Key (KEK) - derived          │           │
│  │    ↓                                          │           │
│  │  Data Encryption Key (DEK) - per artifact    │           │
│  └──────────────────────────────────────────────┘           │
└────────────────────────┬────────────────────────────────────┘
                         │ Encrypted Data + HMAC
                         ▼
┌─────────────────────────────────────────────────────────────┐
│                    ENCRYPTED STORAGE                         │
│  • Object Storage (S3/Azure Blob/MinIO)                      │
│  • Storage-level encryption disabled (we handle it)          │
│  • Only encrypted blobs stored                               │
└─────────────────────────────────────────────────────────────┘
```

---

## 1. Data-at-Rest Encryption

### 1.1 Envelope Encryption Pattern

Each artifact uses **envelope encryption** for maximum security and performance:

```go
// Per-Artifact Encryption Flow
1. Generate random 256-bit DEK (Data Encryption Key)
2. Encrypt artifact data: AES-256-GCM(DEK, artifact_data)
3. Encrypt DEK: AES-256-GCM(KEK, DEK) → encrypted_DEK
4. Store: {encrypted_data, encrypted_DEK, nonce, auth_tag}
```

**Benefits**:
- Unique key per artifact (key compromise limited to one file)
- Fast re-encryption (only re-encrypt DEK, not data)
- Supports key rotation without re-encrypting all data

### 1.2 Encryption Specifications

| Component | Algorithm | Key Size | Purpose |
|-----------|-----------|----------|---------|
| Artifact Data | AES-256-GCM | 256 bits | Confidentiality + Authentication |
| DEK Encryption | AES-256-GCM | 256 bits | Wrap data keys |
| Key Derivation | HKDF-SHA256 | 256 bits | Derive tenant keys |
| Integrity | HMAC-SHA256 | 256 bits | Metadata integrity |

### 1.3 What Gets Encrypted

```
Encrypted:
  ✓ Artifact binary content
  ✓ Artifact metadata (name, version, checksum)
  ✓ Scan results (if containing sensitive data)
  ✓ Configuration files
  ✓ Database sensitive fields (credentials, tokens)
  
Not Encrypted (but integrity-protected):
  - Artifact ID (needed for indexing)
  - Upload timestamp
  - Tenant ID (for isolation)
  - File size (approximate)
```

---

## 2. Key Management Hierarchy

### 2.1 Four-Tier Key Hierarchy

```
┌─────────────────────────────────────────────────────────┐
│ Level 0: KMS Root Key (KMS-managed, never exposed)     │
│   • AWS KMS Customer Master Key (CMK)                   │
│   • Azure Key Vault Key                                 │
│   • HashiCorp Vault Transit Engine                      │
│   • Rotated annually by KMS                             │
└────────────────────┬────────────────────────────────────┘
                     │ encrypts
                     ▼
┌─────────────────────────────────────────────────────────┐
│ Level 1: Tenant Master Key (TMK)                       │
│   • One per tenant (cryptographic isolation)            │
│   • Stored encrypted by KMS Root Key                    │
│   • 256-bit AES key                                     │
│   • Rotated every 90 days                               │
│   • Audit: all access logged                            │
└────────────────────┬────────────────────────────────────┘
                     │ derives (HKDF)
                     ▼
┌─────────────────────────────────────────────────────────┐
│ Level 2: Key Encryption Key (KEK)                      │
│   • Derived per repository/namespace                    │
│   • HKDF(TMK, "repository:" + repo_id)                  │
│   • Cached in memory (encrypted at rest)                │
│   • Derived on-demand                                   │
└────────────────────┬────────────────────────────────────┘
                     │ encrypts
                     ▼
┌─────────────────────────────────────────────────────────┐
│ Level 3: Data Encryption Key (DEK)                     │
│   • Random 256-bit key per artifact                     │
│   • Never stored in plaintext                           │
│   • Encrypted by KEK and stored with artifact           │
│   • Generated fresh for each upload                     │
└─────────────────────────────────────────────────────────┘
```

### 2.2 Key Rotation Strategy

| Key Type | Rotation Period | Impact | Process |
|----------|----------------|---------|---------|
| KMS Root Key | 365 days | All tenants | KMS automatic, re-encrypt TMKs |
| Tenant Master Key | 90 days | Single tenant | Re-encrypt KEKs, lazy DEK migration |
| KEK | Derived on-demand | N/A | Re-derive from new TMK |
| DEK | Never (immutable) | Single artifact | N/A (re-upload to change) |

**Lazy Rotation**: Old keys remain valid for decryption, new uploads use new keys.

---

## 3. Data-in-Transit Protection

### 3.1 TLS Configuration

```yaml
# Minimum TLS Configuration
TLS Version: 1.3 only (1.2 deprecated)
Cipher Suites:
  - TLS_AES_256_GCM_SHA384
  - TLS_CHACHA20_POLY1305_SHA256
  - TLS_AES_128_GCM_SHA256

Certificate Requirements:
  - RSA 4096-bit or ECDSA P-384
  - Certificate pinning for client SDKs
  - Mutual TLS (mTLS) for service-to-service
```

### 3.2 mTLS for Service Accounts

```
Client Certificate Authentication:
  1. Service accounts issued X.509 client certificates
  2. Certificate CN includes tenant ID + service ID
  3. Certificate rotation every 30 days
  4. Revocation list (CRL) checked on each request
  5. Audit log for all certificate issuance/revocation
```

---

## 4. Tenant Isolation

### 4.1 Cryptographic Isolation

```
Tenant A Data ──[TMK-A]──> Encrypted with unique key
                           ↓
                       Cannot be decrypted by Tenant B

Tenant B Data ──[TMK-B]──> Encrypted with unique key
                           ↓
                       Cannot be decrypted by Tenant A
```

**Enforcement Points**:
1. **Key Access Control**: TMK only accessible with valid tenant context
2. **Database Row-Level Security**: Tenant ID in WHERE clauses
3. **Object Storage Prefixes**: `{tenant_id}/{artifact_id}`
4. **Audit Trail**: Every key access logs tenant + user + timestamp

### 4.2 Tenant Key Isolation Database Schema

```sql
CREATE TABLE tenant_master_keys (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL UNIQUE,
    encrypted_key BYTEA NOT NULL,      -- Encrypted by KMS
    kms_key_id VARCHAR(255) NOT NULL,  -- KMS CMK ID
    version INTEGER NOT NULL,           -- For rotation
    created_at TIMESTAMP NOT NULL,
    rotated_at TIMESTAMP,
    is_active BOOLEAN DEFAULT true,
    
    -- Audit fields
    created_by UUID NOT NULL,
    last_accessed_at TIMESTAMP,
    access_count BIGINT DEFAULT 0,
    
    CONSTRAINT fk_tenant FOREIGN KEY (tenant_id) 
        REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE INDEX idx_tmk_tenant ON tenant_master_keys(tenant_id) 
    WHERE is_active = true;
```

---

## 5. Key Audit and Compliance

### 5.1 Audit Events Logged

```json
{
  "event_type": "key_access",
  "timestamp": "2025-11-13T13:30:00Z",
  "tenant_id": "tenant-uuid",
  "user_id": "user-uuid",
  "key_type": "TMK",
  "key_id": "tmk-uuid",
  "operation": "decrypt",
  "artifact_id": "artifact-uuid",
  "source_ip": "192.168.1.100",
  "user_agent": "securestor-cli/1.0",
  "success": true,
  "audit_chain_hash": "sha256:previous_event_hash"
}
```

### 5.2 Compliance Controls

| Control | Implementation |
|---------|---------------|
| **Access Logging** | Every key operation logged to immutable audit log |
| **Key Inventory** | All keys tracked with creation/rotation/usage metrics |
| **Least Privilege** | Keys only accessible by authorized tenants/users |
| **Separation of Duties** | Key admin ≠ data admin |
| **Automated Rotation** | Keys rotated per policy, alerts on overdue rotation |
| **Tamper Detection** | Audit log hash chain prevents modification |

---

## 6. Implementation Phases

### Phase 1: Core Encryption (Week 1-2)
- [ ] Encryption service with AES-256-GCM
- [ ] Envelope encryption for artifacts
- [ ] Basic key management (in-memory)
- [ ] Encrypted upload/download APIs

### Phase 2: KMS Integration (Week 3-4)
- [ ] AWS KMS integration
- [ ] Azure Key Vault integration
- [ ] HashiCorp Vault integration
- [ ] Tenant master key management

### Phase 3: Key Rotation & Audit (Week 5-6)
- [ ] Automated key rotation
- [ ] Key usage audit logging
- [ ] Compliance reporting dashboard
- [ ] Key inventory management

### Phase 4: Advanced Features (Week 7-8)
- [ ] Client-side encryption SDK
- [ ] Hardware Security Module (HSM) support
- [ ] Bring Your Own Key (BYOK)
- [ ] Key escrow for regulated industries

---

## 7. Operational Security

### 7.1 Key Storage Best Practices

```yaml
Development Environment:
  - Mock KMS (local encryption keys)
  - Warning banners on startup
  - Separate key namespace

Staging Environment:
  - Real KMS with staging keys
  - Automated key rotation testing
  - Audit log validation

Production Environment:
  - Hardware-backed KMS (AWS CloudHSM, Azure Dedicated HSM)
  - Multi-region key replication
  - 24/7 monitoring and alerting
  - Quarterly security audits
```

### 7.2 Incident Response

```
Key Compromise Scenario:
  1. Rotate affected TMK immediately (< 1 hour)
  2. Audit all access logs for suspicious activity
  3. Re-encrypt all artifacts for affected tenant (background job)
  4. Notify tenant security contact
  5. Post-incident review and remediation

Insider Threat Detection:
  - Anomaly detection on key access patterns
  - Alert on bulk key exports
  - Require MFA for key rotation operations
  - Enforce "break glass" procedures for emergency access
```

---

## 8. Performance Considerations

### 8.1 Encryption Performance

```
Benchmarks (per artifact):
  - AES-256-GCM encryption: ~1 GB/s (hardware-accelerated)
  - Key derivation (HKDF): ~100 µs
  - KMS decrypt (TMK): ~50-200 ms (cached for 5 minutes)
  
Optimization Strategies:
  ✓ Stream encryption for large files (chunked processing)
  ✓ In-memory KEK cache (encrypted with process key)
  ✓ Parallel encryption for multi-part uploads
  ✓ Hardware AES-NI CPU instructions
```

### 8.2 Key Caching Strategy

```go
// KEK Cache (Memory)
Cache TTL: 5 minutes
Max Keys: 1000 per instance
Eviction: LRU policy
Encryption: XChaCha20-Poly1305 (process key in env var)

// TMK Cache (Redis)
Cache TTL: 1 hour
Encrypted at rest: Yes (Redis encryption)
Replication: Redis Sentinel/Cluster
```

---

## 9. Migration Strategy

### 9.1 Existing Data Migration

```
Phase 1: Parallel Run (2 weeks)
  - New uploads → encrypted
  - Old artifacts → unencrypted (read-only)
  - Add encryption_version field to track status

Phase 2: Background Encryption (4-6 weeks)
  - Queue all existing artifacts for encryption
  - Re-encrypt during off-peak hours
  - Progress monitoring dashboard

Phase 3: Deprecation (2 weeks)
  - Mark unencrypted reads with warnings
  - Require re-upload for critical artifacts
  - Delete unencrypted copies after verification

Phase 4: Enforcement (Ongoing)
  - Block unencrypted uploads
  - Audit for any remaining plaintext
```

---

## 10. Monitoring & Alerts

```yaml
Key Metrics:
  - encryption_operations_total{operation, status}
  - encryption_latency_seconds{operation, percentile}
  - key_rotation_age_days{key_type, tenant_id}
  - kms_api_calls_total{operation, status}
  - failed_decryption_attempts_total{tenant_id, reason}

Critical Alerts:
  - Key rotation overdue (>100 days for TMK)
  - KMS API errors >1% failure rate
  - Unusual key access patterns (>1000 ops/hour/user)
  - Failed decryption spike (>10 failures/minute)
  - TMK access from unauthorized service
```

---

## Security Guarantees

✅ **Confidentiality**: AES-256-GCM ensures data unreadable without keys  
✅ **Integrity**: GCM authentication tags detect tampering  
✅ **Tenant Isolation**: Separate TMK per tenant, cryptographically enforced  
✅ **Auditability**: Every key operation logged immutably  
✅ **Forward Secrecy**: Key rotation limits exposure window  
✅ **Defense in Depth**: Multiple encryption layers (TLS + at-rest)  
✅ **Compliance Ready**: Meets GDPR, HIPAA, PCI-DSS, SOC 2 requirements  

---

## Next Steps

1. Review and approve architecture
2. Provision KMS resources (AWS KMS/Azure Key Vault)
3. Implement core encryption service
4. Add integration tests with test vectors
5. Security audit by external firm
6. Gradual rollout to production

---

**Document Version**: 1.0  
**Last Updated**: November 13, 2025  
**Owner**: Security Team  
**Reviewers**: Engineering, Compliance, InfoSec
