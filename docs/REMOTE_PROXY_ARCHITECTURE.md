# Remote Proxy Architecture for External Repository Integration

## Executive Summary

This document provides a comprehensive architecture for implementing a **Remote Proxy** feature in SecureStor, enabling transparent caching and proxying of artifacts from external repositories (Maven Central, npm Registry, PyPI, Docker Hub, etc.) while maintaining SecureStor's security, compliance, and scanning capabilities.

---

## Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [Core Components](#core-components)
3. [Request Flow](#request-flow)
4. [Implementation Strategy](#implementation-strategy)
5. [Data Models](#data-models)
6. [Caching Strategy](#caching-strategy)
7. [Security & Compliance](#security--compliance)
8. [Configuration](#configuration)
9. [API Design](#api-design)
10. [Performance Optimization](#performance-optimization)
11. [Monitoring & Observability](#monitoring--observability)
12. [Migration & Deployment](#migration--deployment)

---

## Architecture Overview

### Current State
```
┌─────────────┐
│   Client    │
└──────┬──────┘
       │
       ▼
┌─────────────────────────┐
│   SecureStor API        │
│  (Local Storage Only)   │
└──────┬──────────────────┘
       │
       ▼
┌─────────────────────────┐
│  Local Blob Storage     │
│  (Erasure Coded)        │
└─────────────────────────┘
```

### Proposed State with Remote Proxy
```
┌─────────────┐
│   Client    │
│ (Maven/npm/ │
│  Docker)    │
└──────┬──────┘
       │
       ▼
┌─────────────────────────────────────────────────────┐
│              SecureStor API Gateway                 │
│         (Request Router & Authenticator)            │
└──────┬──────────────────────────────────────────────┘
       │
       ├─────────────┬──────────────┬─────────────────┐
       ▼             ▼              ▼                 ▼
┌─────────────┐ ┌──────────┐ ┌──────────┐ ┌────────────────┐
│   Local     │ │  Remote  │ │ Virtual  │ │    Cache       │
│ Repository  │ │  Proxy   │ │Repository│ │   Manager      │
└──────┬──────┘ └────┬─────┘ └────┬─────┘ └────────┬───────┘
       │             │             │                │
       │             ▼             │                ▼
       │      ┌─────────────┐     │         ┌─────────────┐
       │      │   Proxy     │     │         │   Cache     │
       │      │   Engine    │     │         │   Storage   │
       │      └──────┬──────┘     │         │  (Redis +   │
       │             │             │         │   Local)    │
       │             ▼             │         └─────────────┘
       │      ┌─────────────────────────┐         │
       │      │  Remote Repositories    │         │
       │      ├─────────────────────────┤         │
       │      │ • Maven Central         │         │
       │      │ • npm Registry          │         │
       │      │ • Docker Hub            │         │
       │      │ • PyPI                  │         │
       │      │ • Custom Registries     │         │
       │      └─────────────────────────┘         │
       │                                          │
       ▼                                          ▼
┌──────────────────────────────────────────────────────┐
│          Background Processing Pipeline              │
├──────────────────────────────────────────────────────┤
│  1. Security Scanning (OWASP, Blint, Grype)         │
│  2. Vulnerability Analysis (CVE Detection)           │
│  3. License Compliance Check                         │
│  4. Metadata Extraction & Indexing                   │
│  5. Compliance Policy Enforcement                    │
│  6. Replication & Backup                             │
└──────────────────────────────────────────────────────┘
       │
       ▼
┌──────────────────────────────────────────────────────┐
│          Unified Storage Layer                       │
├──────────────────────────────────────────────────────┤
│  • Local Erasure-Coded Storage                       │
│  • Cloud Storage (S3, GCP, Azure)                    │
│  • Metadata Database (PostgreSQL)                    │
└──────────────────────────────────────────────────────┘
```

---

## Core Components

### 1. Remote Proxy Engine

**Purpose**: Handles proxying requests to external repositories with intelligent caching and security.

**Responsibilities**:
- Detect and route requests to appropriate external registries
- Manage authentication/authorization with upstream repositories
- Handle protocol-specific communication (Maven, npm, Docker Registry V2, PyPI)
- Stream artifacts efficiently
- Trigger background security scans
- Update cache and metadata

**Key Interfaces**:
```go
type RemoteProxyEngine interface {
    // Fetch artifact from remote repository
    FetchArtifact(ctx context.Context, req ProxyRequest) (*ProxyResponse, error)
    
    // Check if artifact exists in remote
    ExistsInRemote(ctx context.Context, req ProxyRequest) (bool, error)
    
    // Get artifact metadata from remote
    GetRemoteMetadata(ctx context.Context, req ProxyRequest) (*ArtifactMetadata, error)
    
    // List available versions from remote
    ListRemoteVersions(ctx context.Context, packageName string) ([]string, error)
    
    // Health check for remote repositories
    CheckRemoteHealth(ctx context.Context, remoteURL string) (*RemoteHealthStatus, error)
}
```

### 2. Cache Manager

**Purpose**: Multi-tier caching for proxied artifacts with TTL and eviction policies.

**Cache Tiers**:
1. **L1 Cache**: Redis (Metadata, small artifacts < 10MB)
2. **L2 Cache**: Local Disk (Medium artifacts, 10MB - 1GB)
3. **L3 Cache**: Cloud Storage (Large artifacts, > 1GB)

**Cache Policies**:
- **TTL-based expiration**: Configurable per artifact type
- **LRU eviction**: Least Recently Used when storage limit reached
- **Smart pre-warming**: Predictive caching based on usage patterns
- **Conditional caching**: Based on artifact popularity and size

**Key Interfaces**:
```go
type CacheManager interface {
    // Get artifact from cache
    Get(ctx context.Context, key CacheKey) (*CachedArtifact, error)
    
    // Store artifact in cache
    Put(ctx context.Context, key CacheKey, artifact *Artifact, ttl time.Duration) error
    
    // Invalidate cache entry
    Invalidate(ctx context.Context, key CacheKey) error
    
    // Get cache statistics
    GetStats(ctx context.Context) (*CacheStats, error)
    
    // Pre-warm cache with popular artifacts
    PreWarm(ctx context.Context, artifacts []string) error
}
```

### 3. Protocol Adapters

**Purpose**: Handle protocol-specific communication with different registry types.

**Adapters**:

#### Maven Adapter
```go
type MavenProxyAdapter struct {
    baseURL      string
    client       *http.Client
    credentials  *Credentials
}

// Example: Proxy request for Maven artifact
// GET /maven-proxy/org/springframework/boot/spring-boot-starter/3.2.0/spring-boot-starter-3.2.0.jar
func (m *MavenProxyAdapter) FetchArtifact(ctx context.Context, groupID, artifactID, version, extension string) (io.ReadCloser, error)
```

#### npm Adapter
```go
type NpmProxyAdapter struct {
    registryURL  string
    client       *http.Client
    authToken    string
}

// Example: Proxy request for npm package
// GET /npm-proxy/express/4.18.2
func (n *NpmProxyAdapter) FetchPackage(ctx context.Context, packageName, version string) (io.ReadCloser, error)
```

#### Docker Adapter
```go
type DockerProxyAdapter struct {
    registryURL  string
    client       *http.Client
    credentials  *RegistryCredentials
}

// Example: Proxy request for Docker image
// GET /v2-proxy/library/nginx/manifests/latest
func (d *DockerProxyAdapter) GetManifest(ctx context.Context, repository, tag string) (*Manifest, error)
func (d *DockerProxyAdapter) GetBlob(ctx context.Context, repository, digest string) (io.ReadCloser, error)
```

#### PyPI Adapter
```go
type PyPIProxyAdapter struct {
    indexURL     string
    client       *http.Client
}

// Example: Proxy request for Python package
// GET /pypi-proxy/packages/requests/2.31.0/requests-2.31.0.tar.gz
func (p *PyPIProxyAdapter) FetchPackage(ctx context.Context, packageName, version string) (io.ReadCloser, error)
```

### 4. Request Router

**Purpose**: Intelligent routing of client requests to local storage, cache, or remote proxy.

**Decision Logic**:
```
1. Check if artifact exists locally → Serve from local storage
2. Check if artifact in cache → Serve from cache
3. Check if remote proxy configured → Fetch from remote
4. Return 404 Not Found
```

**Implementation**:
```go
type RequestRouter struct {
    localRepo      *RepositoryService
    cacheManager   *CacheManager
    proxyEngine    *RemoteProxyEngine
    policyEngine   *PolicyEngine
}

func (r *RequestRouter) RouteRequest(ctx context.Context, req *ArtifactRequest) (*ArtifactResponse, error) {
    // 1. Check local repository
    if artifact, err := r.localRepo.GetArtifact(ctx, req); err == nil {
        return r.serveLocal(ctx, artifact)
    }
    
    // 2. Check cache
    if cached, err := r.cacheManager.Get(ctx, req.ToCacheKey()); err == nil {
        return r.serveFromCache(ctx, cached)
    }
    
    // 3. Check remote proxy configuration
    if repo := r.getRemoteProxy(req.RepositoryName); repo != nil {
        return r.proxyFromRemote(ctx, repo, req)
    }
    
    return nil, ErrNotFound
}
```

### 5. Background Processor

**Purpose**: Asynchronous processing of proxied artifacts for security and compliance.

**Processing Pipeline**:
```go
type BackgroundProcessor struct {
    scanService       *ScanService
    complianceService *ComplianceService
    storageAdapter    *StorageAdapter
    eventQueue        *EventQueue
}

// Events triggered when artifact is proxied
type ArtifactProxiedEvent struct {
    ArtifactID   string
    RepositoryID string
    RemoteURL    string
    CachedAt     time.Time
}

func (bp *BackgroundProcessor) ProcessProxiedArtifact(ctx context.Context, event *ArtifactProxiedEvent) error {
    // 1. Schedule security scan
    bp.scanService.ScheduleScan(ctx, event.ArtifactID)
    
    // 2. Extract and store metadata
    bp.extractMetadata(ctx, event)
    
    // 3. Check license compliance
    bp.complianceService.CheckCompliance(ctx, event.ArtifactID)
    
    // 4. Update search index
    bp.updateSearchIndex(ctx, event)
    
    // 5. Trigger webhooks/notifications
    bp.notifyListeners(ctx, event)
    
    return nil
}
```

---

## Request Flow

### Scenario 1: First-time Request (Cache Miss)

```
Client → SecureStor → Router → Local Check (MISS) → Cache Check (MISS) 
  → Remote Proxy → External Registry → Download → Stream to Client
  → Background: Save to Cache → Trigger Security Scan → Store Metadata
```

**Detailed Steps**:

1. **Client Request**: `GET /npm-proxy/express/4.18.2`
2. **Authentication**: Verify client credentials/API key
3. **Authorization**: Check repository access permissions
4. **Local Lookup**: Query database for `express@4.18.2`
5. **Cache Lookup**: Check Redis/Local cache
6. **Remote Proxy**:
   - Resolve remote URL: `https://registry.npmjs.org/express/4.18.2`
   - Authenticate with npm registry (if required)
   - Stream download from npm
   - Calculate checksum during streaming
7. **Streaming Response**: Stream to client while downloading
8. **Background Processing** (Async):
   - Save to cache (Redis + Local)
   - Create artifact record in database
   - Queue security scan job
   - Extract package.json metadata
   - Check license compliance
   - Update search index

**Timeline**:
- **Client sees response**: 200-500ms (streaming starts immediately)
- **Download complete**: 1-5s (depending on size)
- **Background processing**: 30s-5min (async, doesn't block client)

### Scenario 2: Cached Request (Cache Hit)

```
Client → SecureStor → Router → Local Check (MISS) → Cache Check (HIT)
  → Serve from Cache → Update LRU Stats
```

**Response Time**: 10-50ms (served from Redis/Local cache)

### Scenario 3: Local Request

```
Client → SecureStor → Router → Local Check (HIT)
  → Serve from Local Storage → No remote call needed
```

**Response Time**: 20-100ms (served from erasure-coded local storage)

---

## Implementation Strategy

### Phase 1: Foundation (Week 1-2)

**Goals**:
- Establish core interfaces and data models
- Implement basic cache manager
- Create remote proxy engine skeleton

**Tasks**:
1. Create database schema for remote repositories
2. Implement `RemoteProxyEngine` interface
3. Implement `CacheManager` with Redis support
4. Add configuration management for remote proxies
5. Update repository model to support `remote` type

**Database Changes**:
```sql
-- Add remote proxy configuration
ALTER TABLE repositories 
ADD COLUMN proxy_config JSONB;

-- Proxy configuration structure
{
  "upstream_url": "https://registry.npmjs.org",
  "auth_type": "bearer|basic|none",
  "credentials": "encrypted_ref",
  "cache_ttl": 3600,
  "cache_enabled": true,
  "scan_on_cache": true,
  "allowed_patterns": ["*"],
  "blocked_patterns": []
}

-- Cache tracking table
CREATE TABLE proxied_artifacts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    artifact_id UUID REFERENCES artifacts(artifact_id),
    repository_id UUID REFERENCES repositories(id),
    remote_url TEXT NOT NULL,
    cached_at TIMESTAMPTZ DEFAULT NOW(),
    cache_hit_count INTEGER DEFAULT 0,
    last_accessed TIMESTAMPTZ,
    cache_tier TEXT, -- 'redis', 'local', 'cloud'
    ttl INTERVAL,
    expires_at TIMESTAMPTZ,
    checksum TEXT,
    metadata JSONB
);

CREATE INDEX idx_proxied_artifacts_repository ON proxied_artifacts(repository_id);
CREATE INDEX idx_proxied_artifacts_expires ON proxied_artifacts(expires_at);
```

### Phase 2: Protocol Adapters (Week 3-4)

**Goals**:
- Implement Maven, npm, Docker, PyPI adapters
- Handle protocol-specific authentication
- Support metadata extraction

**Implementation**:

```go
// internal/proxy/adapters/maven_adapter.go
package adapters

import (
    "context"
    "fmt"
    "io"
    "net/http"
    "path"
)

type MavenProxyAdapter struct {
    config      *MavenProxyConfig
    httpClient  *http.Client
}

type MavenProxyConfig struct {
    UpstreamURL string
    Username    string
    Password    string
    Timeout     time.Duration
}

func (m *MavenProxyAdapter) FetchArtifact(ctx context.Context, req *MavenRequest) (*ProxyResponse, error) {
    // Construct Maven URL: groupId/artifactId/version/filename
    // Example: org/springframework/boot/spring-boot-starter/3.2.0/spring-boot-starter-3.2.0.jar
    artifactPath := m.buildArtifactPath(req)
    url := fmt.Sprintf("%s/%s", m.config.UpstreamURL, artifactPath)
    
    httpReq, err := http.NewRequestWithContext(ctx, "GET", url, nil)
    if err != nil {
        return nil, err
    }
    
    // Add authentication if configured
    if m.config.Username != "" {
        httpReq.SetBasicAuth(m.config.Username, m.config.Password)
    }
    
    resp, err := m.httpClient.Do(httpReq)
    if err != nil {
        return nil, err
    }
    
    if resp.StatusCode != http.StatusOK {
        resp.Body.Close()
        return nil, fmt.Errorf("upstream returned status %d", resp.StatusCode)
    }
    
    return &ProxyResponse{
        Body:        resp.Body,
        ContentType: resp.Header.Get("Content-Type"),
        Size:        resp.ContentLength,
        Checksum:    resp.Header.Get("X-Checksum-SHA256"),
        Metadata: map[string]interface{}{
            "upstream_url": url,
            "fetched_at":   time.Now(),
        },
    }, nil
}
```

### Phase 3: Integration (Week 5-6)

**Goals**:
- Integrate proxy engine with existing API endpoints
- Update Docker, npm, Maven handlers
- Implement request routing logic

**API Handler Updates**:

```go
// internal/api/npm_handler.go

func (h *NpmHandler) HandlePackageDownload(c *gin.Context) {
    packageName := c.Param("package")
    version := c.Param("version")
    
    // 1. Check if this is a remote proxy repository
    repo, err := h.repoService.GetByName(c.Request.Context(), packageName)
    if err == nil && repo.RepositoryType == "remote" {
        // Proxy request to remote
        h.proxyRemotePackage(c, repo, packageName, version)
        return
    }
    
    // 2. Serve from local storage (existing logic)
    h.serveLocalPackage(c, packageName, version)
}

func (h *NpmHandler) proxyRemotePackage(c *gin.Context, repo *models.Repository, packageName, version string) {
    ctx := c.Request.Context()
    
    // Check cache first
    cacheKey := CacheKey{
        RepositoryID: repo.ID,
        Package:      packageName,
        Version:      version,
    }
    
    if cached, err := h.cacheManager.Get(ctx, cacheKey); err == nil {
        h.serveCached(c, cached)
        return
    }
    
    // Fetch from remote
    proxyReq := &ProxyRequest{
        RepositoryID: repo.ID,
        PackageName:  packageName,
        Version:      version,
        RemoteURL:    repo.RemoteURL,
    }
    
    resp, err := h.proxyEngine.FetchArtifact(ctx, proxyReq)
    if err != nil {
        c.JSON(http.StatusNotFound, gin.H{"error": "package not found"})
        return
    }
    defer resp.Body.Close()
    
    // Stream response while caching
    tee := io.TeeReader(resp.Body, newCacheWriter(h.cacheManager, cacheKey))
    
    c.Header("Content-Type", resp.ContentType)
    c.Header("Content-Length", fmt.Sprintf("%d", resp.Size))
    c.Status(http.StatusOK)
    io.Copy(c.Writer, tee)
    
    // Trigger background processing
    h.eventQueue.Publish(&ArtifactProxiedEvent{
        RepositoryID: repo.ID.String(),
        PackageName:  packageName,
        Version:      version,
        CachedAt:     time.Now(),
    })
}
```

### Phase 4: Advanced Features (Week 7-8)

**Goals**:
- Implement virtual repositories (aggregate multiple remotes)
- Add smart caching policies
- Implement metrics and monitoring

**Virtual Repository**:
```go
type VirtualRepository struct {
    ID            uuid.UUID
    Name          string
    Type          string // "virtual"
    RemoteRepos   []uuid.UUID // List of remote proxy repositories
    ResolutionOrder []uuid.UUID // Order to check remotes
    LocalRepo     uuid.UUID    // Optional local repository
}

// Resolution logic for virtual repositories
func (v *VirtualRepositoryResolver) ResolveArtifact(ctx context.Context, req *ArtifactRequest) (*Artifact, error) {
    // 1. Check local repository first
    if v.LocalRepo != nil {
        if artifact := v.checkLocal(ctx, req); artifact != nil {
            return artifact, nil
        }
    }
    
    // 2. Check remote repositories in order
    for _, repoID := range v.ResolutionOrder {
        if artifact := v.checkRemote(ctx, repoID, req); artifact != nil {
            return artifact, nil
        }
    }
    
    return nil, ErrNotFound
}
```

---

## Data Models

### Remote Repository Configuration

```go
type RemoteRepositoryConfig struct {
    ID                uuid.UUID              `json:"id"`
    Name              string                 `json:"name"`
    Type              string                 `json:"type"` // docker, npm, maven, pypi
    UpstreamURL       string                 `json:"upstream_url"`
    AuthType          string                 `json:"auth_type"` // none, basic, bearer, token
    Credentials       *EncryptedCredentials  `json:"-"`
    CacheEnabled      bool                   `json:"cache_enabled"`
    CacheTTL          time.Duration          `json:"cache_ttl"`
    ScanOnCache       bool                   `json:"scan_on_cache"`
    AllowedPatterns   []string               `json:"allowed_patterns"`
    BlockedPatterns   []string               `json:"blocked_patterns"`
    MaxArtifactSize   int64                  `json:"max_artifact_size"`
    Timeout           time.Duration          `json:"timeout"`
    RetryAttempts     int                    `json:"retry_attempts"`
    HealthCheckURL    string                 `json:"health_check_url"`
    Metadata          map[string]interface{} `json:"metadata"`
}
```

### Cached Artifact Metadata

```go
type CachedArtifact struct {
    ID              uuid.UUID              `json:"id"`
    ArtifactID      uuid.UUID              `json:"artifact_id"`
    RepositoryID    uuid.UUID              `json:"repository_id"`
    RemoteURL       string                 `json:"remote_url"`
    CacheTier       string                 `json:"cache_tier"` // redis, local, cloud
    CachedAt        time.Time              `json:"cached_at"`
    ExpiresAt       time.Time              `json:"expires_at"`
    AccessCount     int64                  `json:"access_count"`
    LastAccessed    time.Time              `json:"last_accessed"`
    Size            int64                  `json:"size"`
    Checksum        string                 `json:"checksum"`
    CompressedSize  int64                  `json:"compressed_size"`
    CachePath       string                 `json:"cache_path"`
    Metadata        map[string]interface{} `json:"metadata"`
}
```

---

## Caching Strategy

### Multi-Tier Cache Architecture

> **As implemented:** each API replica serves proxied downloads from its own
> content-addressed disk cache, backed by a shared object-storage tier (S3,
> S3-compatible, GCS or Azure Blob) that every replica fills and reads. There is
> no Redis tier for artifact bytes. See [PROXY_SHARED_CACHE.md](PROXY_SHARED_CACHE.md);
> the tier diagram below is the original design.

```
┌──────────────────────────────────────────────────┐
│              Request Router                      │
└────────────────┬─────────────────────────────────┘
                 │
       ┌─────────┴──────────┬──────────────┐
       ▼                    ▼              ▼
┌─────────────┐      ┌─────────────┐  ┌─────────────┐
│  L1 Cache   │      │  L2 Cache   │  │  L3 Cache   │
│   (Redis)   │      │   (Local    │  │   (Cloud    │
│             │      │    Disk)    │  │   Storage)  │
├─────────────┤      ├─────────────┤  ├─────────────┤
│ • Metadata  │      │ • Medium    │  │ • Large     │
│ • Small pkg │      │   artifacts │  │   artifacts │
│   (<10MB)   │      │   (10MB-    │  │   (>1GB)    │
│ • Hot data  │      │    1GB)     │  │ • Cold data │
│ • TTL: 1hr  │      │ • TTL: 24hr │  │ • TTL: 7d   │
└─────────────┘      └─────────────┘  └─────────────┘
       │                    │              │
       └────────────────────┴──────────────┘
                           │
                           ▼
                 ┌─────────────────┐
                 │  Remote Fetch   │
                 │  (if all miss)  │
                 └─────────────────┘
```

### Cache Policies

**1. Size-Based Caching**:
```go
func (cm *CacheManager) selectCacheTier(size int64) CacheTier {
    switch {
    case size < 10*MB:
        return CacheTierRedis
    case size < 1*GB:
        return CacheTierLocal
    default:
        return CacheTierCloud
    }
}
```

**2. Popularity-Based Caching**:
```go
// Track access patterns
type ArtifactPopularity struct {
    PackageName string
    AccessCount int64
    LastAccess  time.Time
    Score       float64 // Weighted score
}

// Cache popular artifacts more aggressively
func (cm *CacheManager) shouldCache(artifact *Artifact, stats *ArtifactPopularity) bool {
    // High popularity → longer TTL, priority caching
    if stats.Score > 0.8 {
        return true
    }
    
    // Recent access → cache
    if time.Since(stats.LastAccess) < 1*time.Hour {
        return true
    }
    
    return false
}
```

**3. Conditional Caching**:
```go
// Don't cache snapshots, cache releases
func (cm *CacheManager) getCacheTTL(artifact *Artifact) time.Duration {
    // Maven snapshots: short TTL
    if strings.Contains(artifact.Version, "SNAPSHOT") {
        return 1 * time.Hour
    }
    
    // Stable releases: long TTL
    if isStableVersion(artifact.Version) {
        return 7 * 24 * time.Hour
    }
    
    // Pre-releases: medium TTL
    return 24 * time.Hour
}
```

### Cache Eviction

**LRU with Size Limits**:
```go
type CacheEvictionPolicy struct {
    MaxSize         int64 // Max cache size in bytes
    EvictionPercent float64 // Evict 20% when limit reached
}

func (cm *CacheManager) evict(ctx context.Context) error {
    stats := cm.getStats()
    if stats.UsedSpace < cm.policy.MaxSize {
        return nil
    }
    
    // Get LRU candidates
    candidates := cm.getLRUCandidates()
    
    targetSize := int64(float64(cm.policy.MaxSize) * (1 - cm.policy.EvictionPercent))
    
    for _, artifact := range candidates {
        cm.remove(artifact.ID)
        stats.UsedSpace -= artifact.Size
        
        if stats.UsedSpace <= targetSize {
            break
        }
    }
    
    return nil
}
```

---

## Security & Compliance

### 1. Automatic Security Scanning

**All proxied artifacts undergo automatic security scanning**:

```go
func (bp *BackgroundProcessor) scanProxiedArtifact(ctx context.Context, artifact *Artifact) error {
    // Create scan job
    scan := &models.Scan{
        ArtifactID: artifact.ID,
        ScanType:   "proxied_artifact",
        Priority:   "normal",
        Config: ScanConfig{
            VulnerabilityScan: true,
            MalwareScan:       true,
            LicenseScan:       true,
            DependencyScan:    true,
        },
    }
    
    result, err := bp.scanService.PerformScan(ctx, scan)
    if err != nil {
        return err
    }
    
    // Block artifact if critical vulnerabilities found
    if result.HasCriticalVulnerabilities() {
        bp.blockArtifact(ctx, artifact.ID, result)
    }
    
    return nil
}
```

### 2. Policy Enforcement

**OPA policies for proxied artifacts**:

```rego
# policies/proxy_security.rego
package proxy

# Block artifacts with critical CVEs
deny[msg] {
    input.artifact.scan_result.critical_count > 0
    msg := sprintf("Artifact %s blocked: %d critical vulnerabilities", [
        input.artifact.name,
        input.artifact.scan_result.critical_count
    ])
}

# Block untrusted licenses
deny[msg] {
    input.artifact.license
    not allowed_license(input.artifact.license)
    msg := sprintf("Artifact %s blocked: license %s not allowed", [
        input.artifact.name,
        input.artifact.license
    ])
}

# Require scan completion before serving
allow_serve {
    input.artifact.scan_status == "completed"
    input.artifact.scan_result.risk_level != "critical"
}
```

### 3. Credential Management

**Secure storage of upstream credentials**:

```go
type CredentialManager struct {
    vault *VaultClient // HashiCorp Vault or similar
}

func (cm *CredentialManager) StoreCredentials(ctx context.Context, repoID uuid.UUID, creds *Credentials) error {
    encrypted, err := cm.vault.Encrypt(ctx, creds.ToJSON())
    if err != nil {
        return err
    }
    
    return cm.db.StoreEncryptedCredentials(repoID, encrypted)
}

func (cm *CredentialManager) GetCredentials(ctx context.Context, repoID uuid.UUID) (*Credentials, error) {
    encrypted, err := cm.db.GetEncryptedCredentials(repoID)
    if err != nil {
        return nil, err
    }
    
    decrypted, err := cm.vault.Decrypt(ctx, encrypted)
    if err != nil {
        return nil, err
    }
    
    return ParseCredentials(decrypted)
}
```

---

## Configuration

### Repository Configuration

**Creating a remote proxy repository via API**:

```bash
curl -X POST http://localhost:8080/api/v1/repositories \
  -H "Content-Type: application/json" \
  -d '{
    "name": "maven-central-proxy",
    "type": "maven",
    "repository_type": "remote",
    "description": "Proxy to Maven Central",
    "remote_url": "https://repo1.maven.org/maven2",
    "public_access": true,
    "enable_indexing": true,
    "proxy_config": {
      "cache_enabled": true,
      "cache_ttl": "24h",
      "scan_on_cache": true,
      "max_artifact_size": 1073741824,
      "timeout": "5m",
      "retry_attempts": 3,
      "allowed_patterns": ["*"],
      "blocked_patterns": ["*-SNAPSHOT"]
    }
  }'
```

**Creating npm proxy**:

```bash
curl -X POST http://localhost:8080/api/v1/repositories \
  -H "Content-Type: application/json" \
  -d '{
    "name": "npmjs-proxy",
    "type": "npm",
    "repository_type": "remote",
    "remote_url": "https://registry.npmjs.org",
    "proxy_config": {
      "cache_enabled": true,
      "cache_ttl": "1h",
      "scan_on_cache": true,
      "auth_type": "none"
    }
  }'
```

**Creating Docker Hub proxy**:

```bash
curl -X POST http://localhost:8080/api/v1/repositories \
  -H "Content-Type: application/json" \
  -d '{
    "name": "dockerhub-proxy",
    "type": "docker",
    "repository_type": "remote",
    "remote_url": "https://registry-1.docker.io",
    "username": "myuser",
    "password": "mytoken",
    "proxy_config": {
      "cache_enabled": true,
      "cache_ttl": "72h",
      "scan_on_cache": true,
      "auth_type": "basic"
    }
  }'
```

### Client Configuration

**Maven (`~/.m2/settings.xml`)**:
```xml
<settings>
  <mirrors>
    <mirror>
      <id>securestor-maven</id>
      <mirrorOf>central</mirrorOf>
      <url>http://localhost:8080/maven-proxy/maven-central-proxy</url>
    </mirror>
  </mirrors>
</settings>
```

**npm (`.npmrc`)**:
```ini
registry=http://localhost:8080/npm-proxy/npmjs-proxy
```

**Docker (`/etc/docker/daemon.json`)**:
```json
{
  "registry-mirrors": [
    "http://localhost:8080/v2-proxy/dockerhub-proxy"
  ]
}
```

---

## API Design

### Remote Proxy Endpoints

```
# Maven Proxy
GET /maven-proxy/{repo-name}/{groupId}/{artifactId}/{version}/{filename}

# npm Proxy
GET /npm-proxy/{repo-name}/{package}
GET /npm-proxy/{repo-name}/{package}/{version}
GET /npm-proxy/{repo-name}/{package}/-/{tarball}

# Docker Proxy
GET /v2-proxy/{repo-name}/{image}/manifests/{tag}
GET /v2-proxy/{repo-name}/{image}/blobs/{digest}

# PyPI Proxy
GET /pypi-proxy/{repo-name}/simple/{package}/
GET /pypi-proxy/{repo-name}/packages/{package}/{version}/{filename}

# Admin APIs
POST   /api/v1/repositories                    # Create remote proxy
GET    /api/v1/repositories/{id}/proxy-stats   # Get proxy statistics
POST   /api/v1/repositories/{id}/cache/clear   # Clear cache
GET    /api/v1/proxy/health                    # Check remote health
```

### Proxy Statistics API

```bash
# Get proxy statistics
curl http://localhost:8080/api/v1/repositories/{id}/proxy-stats

# Response
{
  "repository_id": "uuid",
  "repository_name": "maven-central-proxy",
  "statistics": {
    "total_requests": 15420,
    "cache_hits": 12336,
    "cache_misses": 3084,
    "cache_hit_rate": 0.80,
    "total_cached_artifacts": 1523,
    "total_cached_size_bytes": 5368709120,
    "avg_response_time_ms": 45,
    "remote_fetch_avg_ms": 850,
    "cache_serve_avg_ms": 12,
    "bandwidth_saved_bytes": 4294967296,
    "scan_results": {
      "total_scanned": 1523,
      "vulnerabilities_found": 87,
      "critical": 5,
      "high": 23,
      "medium": 45,
      "low": 14
    }
  },
  "last_24h": {
    "requests": 523,
    "cache_hits": 445,
    "cache_hit_rate": 0.85
  }
}
```

---

## Performance Optimization

### 1. Streaming Downloads

**Stream artifacts while caching**:
```go
func (h *ProxyHandler) streamWithCache(w http.ResponseWriter, r io.Reader, cacheKey string) error {
    // Create multi-writer: client + cache
    cacheWriter := NewCacheWriter(h.cacheManager, cacheKey)
    multiWriter := io.MultiWriter(w, cacheWriter)
    
    // Stream to both client and cache simultaneously
    _, err := io.Copy(multiWriter, r)
    return err
}
```

### 2. Parallel Fetching

**Fetch metadata and artifact in parallel**:
```go
func (pe *ProxyEngine) FetchWithMetadata(ctx context.Context, req *ProxyRequest) (*ProxyResponse, error) {
    var wg sync.WaitGroup
    var artifact io.ReadCloser
    var metadata *ArtifactMetadata
    var errArtifact, errMetadata error
    
    wg.Add(2)
    
    // Fetch artifact
    go func() {
        defer wg.Done()
        artifact, errArtifact = pe.fetchArtifact(ctx, req)
    }()
    
    // Fetch metadata
    go func() {
        defer wg.Done()
        metadata, errMetadata = pe.fetchMetadata(ctx, req)
    }()
    
    wg.Wait()
    
    if errArtifact != nil {
        return nil, errArtifact
    }
    
    return &ProxyResponse{
        Body:     artifact,
        Metadata: metadata,
    }, nil
}
```

### 3. Connection Pooling

**Maintain persistent connections to upstreams**:
```go
func NewProxyHTTPClient(config *HTTPClientConfig) *http.Client {
    transport := &http.Transport{
        MaxIdleConns:        100,
        MaxIdleConnsPerHost: 10,
        IdleConnTimeout:     90 * time.Second,
        TLSHandshakeTimeout: 10 * time.Second,
        DialContext: (&net.Dialer{
            Timeout:   30 * time.Second,
            KeepAlive: 30 * time.Second,
        }).DialContext,
    }
    
    return &http.Client{
        Transport: transport,
        Timeout:   config.Timeout,
    }
}
```

### 4. Pre-warming

**Pre-warm cache with popular packages**:
```go
func (cm *CacheManager) PreWarmCache(ctx context.Context) error {
    // Get top 100 most downloaded packages
    popular := cm.getPopularPackages(100)
    
    // Pre-fetch in parallel
    var wg sync.WaitGroup
    semaphore := make(chan struct{}, 10) // Limit concurrency
    
    for _, pkg := range popular {
        wg.Add(1)
        go func(p *Package) {
            defer wg.Done()
            semaphore <- struct{}{}
            defer func() { <-semaphore }()
            
            cm.fetchAndCache(ctx, p)
        }(pkg)
    }
    
    wg.Wait()
    return nil
}
```

---

## Monitoring & Observability

### Metrics

**Prometheus metrics**:
```go
var (
    proxyRequestsTotal = prometheus.NewCounterVec(
        prometheus.CounterOpts{
            Name: "securestor_proxy_requests_total",
            Help: "Total number of proxy requests",
        },
        []string{"repository", "status"},
    )
    
    proxyCacheHits = prometheus.NewCounterVec(
        prometheus.CounterOpts{
            Name: "securestor_proxy_cache_hits_total",
            Help: "Total number of cache hits",
        },
        []string{"repository", "tier"},
    )
    
    proxyResponseTime = prometheus.NewHistogramVec(
        prometheus.HistogramOpts{
            Name:    "securestor_proxy_response_time_seconds",
            Help:    "Proxy response time in seconds",
            Buckets: prometheus.DefBuckets,
        },
        []string{"repository", "source"},
    )
    
    proxyBandwidthSaved = prometheus.NewCounterVec(
        prometheus.CounterOpts{
            Name: "securestor_proxy_bandwidth_saved_bytes",
            Help: "Bandwidth saved through caching",
        },
        []string{"repository"},
    )
)
```

### Logging

**Structured logging for proxy operations**:
```go
logger.Info("proxying artifact",
    zap.String("repository", repo.Name),
    zap.String("package", req.PackageName),
    zap.String("version", req.Version),
    zap.String("remote_url", remoteURL),
    zap.Duration("duration", time.Since(start)),
    zap.Bool("cache_hit", cacheHit),
    zap.String("cache_tier", cacheTier),
    zap.Int64("size", size),
)
```

### Health Checks

**Remote repository health monitoring**:
```go
func (hc *HealthChecker) CheckRemoteRepository(ctx context.Context, repo *RemoteRepository) (*HealthStatus, error) {
    start := time.Now()
    
    // Check connectivity
    resp, err := http.Get(repo.HealthCheckURL)
    if err != nil {
        return &HealthStatus{
            Status:       "unhealthy",
            ResponseTime: time.Since(start),
            Error:        err.Error(),
        }, nil
    }
    defer resp.Body.Close()
    
    status := "healthy"
    if resp.StatusCode >= 500 {
        status = "degraded"
    }
    
    return &HealthStatus{
        Status:       status,
        ResponseTime: time.Since(start),
        StatusCode:   resp.StatusCode,
    }, nil
}
```

---

## Migration & Deployment

### Deployment Strategy

**Phase 1: Pilot (Week 1)**
- Deploy to development environment
- Configure 1-2 remote proxies (npm, Maven)
- Test with development teams
- Monitor performance and gather feedback

**Phase 2: Staging (Week 2-3)**
- Deploy to staging environment
- Add Docker Hub proxy
- Perform load testing
- Validate security scanning
- Test failover scenarios

**Phase 3: Production Rollout (Week 4-6)**
- Deploy to production
- Gradual rollout: 10% → 50% → 100% traffic
- Monitor metrics closely
- Enable all repository proxies
- Conduct user training

### Rollback Plan

```bash
# If issues arise, disable proxy temporarily
curl -X PATCH http://localhost:8080/api/v1/repositories/{id} \
  -H "Content-Type: application/json" \
  -d '{"proxy_config": {"cache_enabled": false}}'

# Clear cache if corruption detected
curl -X POST http://localhost:8080/api/v1/repositories/{id}/cache/clear
```

---

## Best Practices

### 1. Security
- ✅ Always scan proxied artifacts before serving
- ✅ Encrypt credentials using vault/secrets manager
- ✅ Implement rate limiting on proxy endpoints
- ✅ Use OPA policies to block risky artifacts
- ✅ Audit all proxy requests

### 2. Performance
- ✅ Use streaming downloads (don't buffer entire artifact)
- ✅ Implement multi-tier caching (Redis + Local + Cloud)
- ✅ Pre-warm cache with popular packages
- ✅ Use connection pooling for upstream connections
- ✅ Implement circuit breakers for failing upstreams

### 3. Reliability
- ✅ Implement retry logic with exponential backoff
- ✅ Monitor remote repository health
- ✅ Have fallback mechanisms (serve stale cache if remote down)
- ✅ Set reasonable timeouts
- ✅ Log all errors for debugging

### 4. Cost Optimization
- ✅ Cache aggressively to reduce upstream bandwidth
- ✅ Use TTL-based eviction
- ✅ Monitor cache hit rates
- ✅ Don't cache SNAPSHOT versions aggressively
- ✅ Implement storage quotas

---

## Conclusion

This architecture provides a robust, scalable, and secure foundation for implementing Remote Proxy functionality in SecureStor. Key benefits include:

1. **Transparent Proxying**: Clients use existing tools (Maven, npm, Docker) without modification
2. **Enhanced Security**: All proxied artifacts undergo automatic security scanning
3. **Performance**: Multi-tier caching reduces bandwidth and improves response times
4. **Compliance**: Full audit trail and policy enforcement
5. **Flexibility**: Support for multiple repository types and custom upstreams
6. **Scalability**: Designed for high-throughput production environments

The phased implementation approach ensures low risk and allows for iterative improvements based on real-world usage patterns.

---

## Next Steps

1. Review and approve architecture
2. Create detailed technical specifications
3. Set up development environment
4. Begin Phase 1 implementation
5. Establish success metrics and KPIs
6. Plan user documentation and training

For questions or clarifications, please reach out to the development team.
