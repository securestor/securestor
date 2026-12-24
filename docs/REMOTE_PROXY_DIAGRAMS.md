# Remote Proxy Architecture Diagrams

## System Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         Client Applications Layer                           │
├──────────────┬──────────────┬──────────────┬──────────────┬────────────────┤
│ Maven Client │  npm Client  │ Docker Client│  pip Client  │  Generic HTTP  │
└──────┬───────┴──────┬───────┴──────┬───────┴──────┬───────┴────────┬───────┘
       │              │              │              │                │
       └──────────────┴──────────────┴──────────────┴────────────────┘
                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                        SecureStor API Gateway                               │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │  Authentication & Authorization (OAuth2, API Keys, OIDC)             │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
└────────────────────────────────┬────────────────────────────────────────────┘
                                 │
                                 ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         Request Router                                      │
│  ┌────────────────────────────────────────────────────────────────┐        │
│  │  Decision Logic:                                                │        │
│  │  1. Local Storage Check → Serve if exists                      │        │
│  │  2. Cache Check (L1/L2/L3) → Serve if cached                   │        │
│  │  3. Remote Proxy Check → Fetch if configured                   │        │
│  │  4. Return 404 if not found                                    │        │
│  └────────────────────────────────────────────────────────────────┘        │
└────┬───────────────────┬───────────────────┬───────────────────┬───────────┘
     │                   │                   │                   │
     ▼                   ▼                   ▼                   ▼
┌──────────┐    ┌─────────────────┐   ┌──────────────┐   ┌─────────────┐
│  Local   │    │  Cache Manager  │   │ Remote Proxy │   │  Virtual    │
│  Storage │    │   (Multi-tier)  │   │    Engine    │   │ Repository  │
└──────────┘    └─────────────────┘   └──────────────┘   └─────────────┘
     │                   │                   │                   │
     │          ┌────────┴────────┐          │                   │
     │          ▼                 ▼          │                   │
     │    ┌──────────┐      ┌──────────┐    │                   │
     │    │ L1: Redis│      │L2: Local │    │                   │
     │    │  Cache   │      │   Disk   │    │                   │
     │    │ (<10MB)  │      │(10MB-1GB)│    │                   │
     │    └──────────┘      └──────────┘    │                   │
     │          │                 │          │                   │
     │          └────────┬────────┘          │                   │
     │                   ▼                   │                   │
     │             ┌──────────┐              │                   │
     │             │L3: Cloud │              │                   │
     │             │ Storage  │              │                   │
     │             │  (>1GB)  │              │                   │
     │             └──────────┘              │                   │
     │                                       │                   │
     │                                       ▼                   │
     │                          ┌─────────────────────────┐      │
     │                          │  Protocol Adapters      │      │
     │                          ├─────────────────────────┤      │
     │                          │ • Maven Adapter         │      │
     │                          │ • npm Adapter           │      │
     │                          │ • Docker Adapter        │      │
     │                          │ • PyPI Adapter          │      │
     │                          └────────┬────────────────┘      │
     │                                   │                       │
     │                                   ▼                       │
     │                          ┌─────────────────────────┐      │
     │                          │  External Registries    │      │
     │                          ├─────────────────────────┤      │
     │                          │ • Maven Central         │      │
     │                          │ • npmjs.org             │      │
     │                          │ • Docker Hub            │      │
     │                          │ • PyPI.org              │      │
     │                          │ • Custom Registries     │      │
     │                          └─────────────────────────┘      │
     │                                                            │
     └────────────────────┬───────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                    Background Processing Pipeline                           │
├─────────────────────────────────────────────────────────────────────────────┤
│  Event Queue → [Artifact Proxied Event]                                    │
│                                                                             │
│  Async Workers:                                                             │
│  ┌───────────────────────────────────────────────────────────────────────┐ │
│  │ 1. Security Scanner    → OWASP dep-scan, Grype, Blint               │ │
│  │ 2. Vulnerability Check → CVE database lookup                         │ │
│  │ 3. License Compliance  → SPDX validation                             │ │
│  │ 4. Metadata Extractor  → package.json, pom.xml, manifest parsing     │ │
│  │ 5. Policy Enforcer     → OPA policy evaluation                       │ │
│  │ 6. Search Indexer      → ElasticSearch/PostgreSQL FTS               │ │
│  │ 7. Notification System → Webhooks, Email, Slack                      │ │
│  └───────────────────────────────────────────────────────────────────────┘ │
└────────────────────────────────┬────────────────────────────────────────────┘
                                 │
                                 ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         Unified Storage Layer                               │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌──────────────────┐  ┌──────────────────┐  ┌──────────────────┐         │
│  │ Local Storage    │  │ Cloud Storage    │  │  Database        │         │
│  │ (Erasure Coded)  │  │ (S3/GCP/Azure)   │  │  (PostgreSQL)    │         │
│  │                  │  │                  │  │                  │         │
│  │ • Artifacts      │  │ • Replication    │  │ • Metadata       │         │
│  │ • Cache Storage  │  │ • Backup         │  │ • Audit Logs     │         │
│  │ • Temp Files     │  │ • Archive        │  │ • Scan Results   │         │
│  └──────────────────┘  └──────────────────┘  └──────────────────┘         │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Request Flow Diagram

### Scenario 1: Cache Hit (Fast Path)

```
Client                Router              Cache              Response
  │                     │                   │                    │
  │─── GET package ───►│                   │                    │
  │                     │                   │                    │
  │                     │─── Check Local ──►│                    │
  │                     │◄─── Not Found ────│                    │
  │                     │                   │                    │
  │                     │─── Check Cache ──►│                    │
  │                     │◄─── FOUND! ───────│                    │
  │                     │                   │                    │
  │                     │─── Read Data ────►│                    │
  │◄─── Stream Data ────│◄─── Stream ───────│                    │
  │                     │                   │                    │
  │                     │─── Update Stats ─►│                    │
  │                     │    (LRU, Access) │                    │
  │                     │                   │                    │
 [200 OK]              │                   │                    │
 10-50ms               │                   │                    │
```

### Scenario 2: Cache Miss - Remote Fetch (Slow Path)

```
Client        Router      Cache    Proxy Engine    Remote      Background
  │             │           │           │             │             │
  │─── GET ───►│           │           │             │             │
  │             │           │           │             │             │
  │             │─ Local ──►│           │             │             │
  │             │◄─ MISS ───│           │             │             │
  │             │           │           │             │             │
  │             │─ Cache ──►│           │             │             │
  │             │◄─ MISS ───│           │             │             │
  │             │           │           │             │             │
  │             │─── Fetch from Remote ──────────────►│             │
  │             │           │           │             │             │
  │             │           │           │◄─ Download ─│             │
  │             │           │           │  (Stream)   │             │
  │             │           │           │             │             │
  │◄─ Stream ──│◄─ Stream ─│◄─ Tee ────│             │             │
  │   to       │   to      │  Reader   │             │             │
  │  Client    │  Client   │  (Split)  │             │             │
  │             │           │     │     │             │             │
  │             │           │     └────►│ Save        │             │
  │             │           │           │ to Cache    │             │
  │             │           │           │             │             │
  │             │           │           │──── Event ──────────────►│
  │             │           │           │  (Proxied)  │            │
  │             │           │           │             │    Scan    │
  │             │           │           │             │   Extract  │
  │             │           │           │             │   Comply   │
 [200 OK]       │           │           │             │            │
 1-5 sec        │           │           │             │   (Async)  │
                │           │           │             │   30s-5min │
```

### Scenario 3: Virtual Repository Resolution

```
Client              Router           Virtual Repo         Remote Proxies
  │                   │                    │                     │
  │─── GET pkg ──────►│                    │                     │
  │                   │                    │                     │
  │                   │─── Resolve ───────►│                     │
  │                   │                    │                     │
  │                   │                    │─── Check Local ────►│
  │                   │                    │◄─── Not Found ──────│
  │                   │                    │                     │
  │                   │                    │─── Try Maven ──────►│
  │                   │                    │      Central        │
  │                   │                    │◄─── Not Found ──────│
  │                   │                    │                     │
  │                   │                    │─── Try JCenter ────►│
  │                   │                    │◄─── FOUND! ─────────│
  │                   │                    │                     │
  │◄─── Stream ───────│◄─── Return ───────│                     │
 [200 OK]             │                    │                     │
```

---

## Cache Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Cache Manager                                   │
│                                                                     │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │                    Cache Decision Logic                        │ │
│  │                                                                │ │
│  │  Size < 10MB  ────► L1 (Redis)                                │ │
│  │  10MB - 1GB   ────► L2 (Local Disk)                           │ │
│  │  > 1GB        ────► L3 (Cloud Storage)                        │ │
│  │                                                                │ │
│  │  Popularity Score > 0.8  ────► Priority Caching               │ │
│  │  Stable Release          ────► Long TTL (7 days)              │ │
│  │  SNAPSHOT                ────► Short TTL (1 hour)             │ │
│  └───────────────────────────────────────────────────────────────┘ │
│                                                                     │
│  ┌──────────────────┐  ┌──────────────────┐  ┌─────────────────┐  │
│  │   L1: Redis      │  │  L2: Local Disk  │  │ L3: Cloud (S3)  │  │
│  ├──────────────────┤  ├──────────────────┤  ├─────────────────┤  │
│  │                  │  │                  │  │                 │  │
│  │ Size: 16GB       │  │ Size: 500GB      │  │ Size: Unlimited │  │
│  │ Latency: 1-5ms   │  │ Latency: 10-50ms │  │ Latency: 100ms+ │  │
│  │ Items: ~1.6M     │  │ Items: ~50K      │  │ Items: ~1M      │  │
│  │                  │  │                  │  │                 │  │
│  │ Eviction: LRU    │  │ Eviction: LRU    │  │ Eviction: LRU   │  │
│  │ TTL: 1-24 hours  │  │ TTL: 1-7 days    │  │ TTL: 7-30 days  │  │
│  │                  │  │                  │  │                 │  │
│  │ Use Cases:       │  │ Use Cases:       │  │ Use Cases:      │  │
│  │ • Metadata       │  │ • Common JARs    │  │ • Large JARs    │  │
│  │ • package.json   │  │ • npm packages   │  │ • Docker images │  │
│  │ • pom.xml        │  │ • Python wheels  │  │ • ML models     │  │
│  │ • Hot packages   │  │ • Medium files   │  │ • Archives      │  │
│  └──────────────────┘  └──────────────────┘  └─────────────────┘  │
│                                                                     │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │                     Eviction Strategy                          │ │
│  │                                                                │ │
│  │  When cache full (>90%):                                      │ │
│  │  1. Get LRU candidates (oldest last_accessed)                 │ │
│  │  2. Filter out high-popularity items (score > 0.8)            │ │
│  │  3. Evict until usage drops to 70%                            │ │
│  │  4. Log eviction events for analysis                          │ │
│  └───────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Protocol Adapter Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                      Proxy Engine                                   │
│                                                                     │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │              Protocol Adapter Factory                          │ │
│  │                                                                │ │
│  │  CreateAdapter(type string) -> ProtocolAdapter                │ │
│  │                                                                │ │
│  │  Supported Types:                                             │ │
│  │  • "maven"  → MavenAdapter                                    │ │
│  │  • "npm"    → NpmAdapter                                      │ │
│  │  • "docker" → DockerAdapter                                   │ │
│  │  • "pypi"   → PyPIAdapter                                     │ │
│  │  • "helm"   → HelmAdapter                                     │ │
│  └───────────────────────────────────────────────────────────────┘ │
│                                                                     │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐            │
│  │ MavenAdapter │  │  NpmAdapter  │  │DockerAdapter │  ...       │
│  ├──────────────┤  ├──────────────┤  ├──────────────┤            │
│  │              │  │              │  │              │            │
│  │ Methods:     │  │ Methods:     │  │ Methods:     │            │
│  │ • Fetch()    │  │ • Fetch()    │  │ • Fetch()    │            │
│  │ • Exists()   │  │ • Exists()   │  │ • Exists()   │            │
│  │ • Metadata() │  │ • Metadata() │  │ • Metadata() │            │
│  │ • List()     │  │ • List()     │  │ • List()     │            │
│  │              │  │              │  │              │            │
│  │ Protocol:    │  │ Protocol:    │  │ Protocol:    │            │
│  │ HTTP/1.1     │  │ HTTPS        │  │ Registry V2  │            │
│  │              │  │              │  │              │            │
│  │ Auth:        │  │ Auth:        │  │ Auth:        │            │
│  │ Basic/None   │  │ Token/Bearer │  │ Bearer Token │            │
│  │              │  │              │  │              │            │
│  │ Path Format: │  │ Path Format: │  │ Path Format: │            │
│  │ {group}/     │  │ {package}/   │  │ v2/{repo}/   │            │
│  │  {artifact}/ │  │  -/{tarball} │  │  blobs/      │            │
│  │  {version}/  │  │              │  │  {digest}    │            │
│  │  {file}      │  │              │  │              │            │
│  └──────────────┘  └──────────────┘  └──────────────┘            │
│                                                                     │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │              Common HTTP Client Configuration                  │ │
│  │                                                                │ │
│  │  • Connection Pooling: 100 max, 10 per host                   │ │
│  │  • Timeout: 5 minutes                                         │ │
│  │  • Retry: 3 attempts with exponential backoff                 │ │
│  │  • Keep-Alive: 30 seconds                                     │ │
│  │  • User-Agent: SecureStor/1.0                                 │ │
│  └───────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Security Scanning Pipeline

```
┌─────────────────────────────────────────────────────────────────────┐
│               Artifact Proxied → Trigger Scan Event                 │
└────────────────────────────┬────────────────────────────────────────┘
                             │
                             ▼
        ┌────────────────────────────────────────────┐
        │         Background Scan Queue              │
        │   (Redis Queue / RabbitMQ / Kafka)         │
        └────────────────┬───────────────────────────┘
                         │
         ┌───────────────┴───────────────┐
         ▼                               ▼
┌─────────────────┐            ┌─────────────────┐
│ Scan Worker #1  │            │ Scan Worker #N  │
└────────┬────────┘            └────────┬────────┘
         │                               │
         └───────────────┬───────────────┘
                         ▼
        ┌────────────────────────────────────────────┐
        │         Parallel Scan Execution            │
        │                                            │
        │  ┌──────────────────────────────────────┐ │
        │  │  1. Download Artifact (if needed)    │ │
        │  └──────────────────────────────────────┘ │
        │                    │                      │
        │  ┌─────────────────┴──────────────────┐  │
        │  ▼                ▼                    ▼  │
        │  ┌──────────┐  ┌──────────┐  ┌──────────┐│
        │  │  OWASP   │  │  Grype   │  │  Blint   ││
        │  │ dep-scan │  │  (Syft)  │  │ (SAST)   ││
        │  └────┬─────┘  └────┬─────┘  └────┬─────┘│
        │       │             │             │       │
        │       └─────────────┴─────────────┘       │
        │                     ▼                     │
        │  ┌──────────────────────────────────────┐ │
        │  │  2. Aggregate Results                │ │
        │  │     • Vulnerabilities (CVEs)         │ │
        │  │     • License Issues                 │ │
        │  │     • Code Quality                   │ │
        │  │     • Malware Detection              │ │
        │  └──────────────────────────────────────┘ │
        │                    │                      │
        │  ┌─────────────────┴──────────────────┐  │
        │  │  3. Policy Evaluation (OPA)        │  │
        │  │     • Check compliance policies    │  │
        │  │     • Block/Allow decisions        │  │
        │  │     • Generate recommendations     │  │
        │  └──────────────────────────────────────┘ │
        │                    │                      │
        │  ┌─────────────────┴──────────────────┐  │
        │  │  4. Store Results                  │  │
        │  │     • Database (PostgreSQL)        │  │
        │  │     • Search Index (ElasticSearch) │  │
        │  │     • Audit Log                    │  │
        │  └──────────────────────────────────────┘ │
        │                    │                      │
        │  ┌─────────────────┴──────────────────┐  │
        │  │  5. Notifications                  │  │
        │  │     • Webhooks                     │  │
        │  │     • Email                        │  │
        │  │     • Slack                        │  │
        │  │     • WebSocket (Real-time UI)     │  │
        │  └──────────────────────────────────────┘ │
        └────────────────────────────────────────────┘
                             │
                             ▼
        ┌────────────────────────────────────────────┐
        │  If Critical Vulnerabilities Found:        │
        │  • Mark artifact as "blocked"              │
        │  • Remove from cache                       │
        │  • Send alerts                             │
        │  • Create remediation ticket               │
        └────────────────────────────────────────────┘
```

---

## Monitoring & Metrics Dashboard

```
┌─────────────────────────────────────────────────────────────────────┐
│                   Proxy Metrics Dashboard                           │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │                Request Statistics                              │ │
│  │                                                                │ │
│  │  Total Requests:    15,420                                    │ │
│  │  Cache Hits:        12,336  (80.0%)  ████████████████████░░   │ │
│  │  Cache Misses:       3,084  (20.0%)  ████░░░░░░░░░░░░░░░░░░   │ │
│  │  Errors:                 12  (0.08%)                          │ │
│  └───────────────────────────────────────────────────────────────┘ │
│                                                                     │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │                Performance Metrics                             │ │
│  │                                                                │ │
│  │  Avg Response Time (Cache):   12ms   ████░░░░░░░░░░░░░        │ │
│  │  Avg Response Time (Remote): 850ms   ████████████████████████ │ │
│  │  P95 Response Time:          150ms                            │ │
│  │  P99 Response Time:         2.5s                              │ │
│  └───────────────────────────────────────────────────────────────┘ │
│                                                                     │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │                Cache Statistics                                │ │
│  │                                                                │ │
│  │  L1 (Redis):        1,234 items  (12.3 GB)  ████████░░░░      │ │
│  │  L2 (Local):          456 items (234.5 GB)  ████████████░░    │ │
│  │  L3 (Cloud):           89 items (1.2 TB)    ██████████████    │ │
│  │                                                                │ │
│  │  Cache Evictions:       45 (last 24h)                         │ │
│  │  Cache Invalidations:    8 (last 24h)                         │ │
│  └───────────────────────────────────────────────────────────────┘ │
│                                                                     │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │                Bandwidth Savings                               │ │
│  │                                                                │ │
│  │  Total Downloaded:      5.2 TB                                │ │
│  │  Served from Cache:     4.1 TB  (78.8%)                       │ │
│  │  Bandwidth Saved:       3.9 TB                                │ │
│  │  Cost Savings (est):    $156 (at $0.04/GB)                    │ │
│  └───────────────────────────────────────────────────────────────┘ │
│                                                                     │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │                Security Scan Results                           │ │
│  │                                                                │ │
│  │  Artifacts Scanned:    1,523                                  │ │
│  │  Critical CVEs:            5  ⚠️                               │ │
│  │  High CVEs:               23  ⚠️                               │ │
│  │  Medium CVEs:             45                                  │ │
│  │  Low CVEs:                14                                  │ │
│  │  Blocked Artifacts:        3  🚫                              │ │
│  └───────────────────────────────────────────────────────────────┘ │
│                                                                     │
│  ┌───────────────────────────────────────────────────────────────┐ │
│  │                Top Packages (Last 24h)                         │ │
│  │                                                                │ │
│  │  1. express@4.18.2              523 requests                  │ │
│  │  2. react@18.2.0                412 requests                  │ │
│  │  3. lodash@4.17.21              387 requests                  │ │
│  │  4. axios@1.4.0                 325 requests                  │ │
│  │  5. spring-boot-starter@3.2.0   298 requests                  │ │
│  └───────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Database Schema Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                      Database Schema                                │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌────────────────────────────────────────────────────────────┐    │
│  │                    repositories                             │    │
│  ├────────────────────────────────────────────────────────────┤    │
│  │ id                    UUID (PK)                            │    │
│  │ name                  VARCHAR                              │    │
│  │ type                  VARCHAR (maven, npm, docker, pypi)   │    │
│  │ repository_type       VARCHAR (local, remote, virtual)     │    │
│  │ remote_url            TEXT                                 │    │
│  │ proxy_config          JSONB ◄─────────────────────┐        │    │
│  │   {                                                │        │    │
│  │     "upstream_url": "...",                         │        │    │
│  │     "cache_enabled": true,                         │        │    │
│  │     "cache_ttl": "24h",                            │        │    │
│  │     "scan_on_cache": true,                         │        │    │
│  │     "auth_type": "basic",                          │        │    │
│  │     ...                                            │        │    │
│  │   }                                                │        │    │
│  │ created_at            TIMESTAMPTZ                  │        │    │
│  └────────────────────────────────────────────────────┼────────┘    │
│                                                       │             │
│  ┌───────────────────────────────────────────────────▼─────────┐   │
│  │                    proxied_artifacts                        │   │
│  ├─────────────────────────────────────────────────────────────┤   │
│  │ id                    UUID (PK)                             │   │
│  │ artifact_id           UUID (FK → artifacts)                 │   │
│  │ repository_id         UUID (FK → repositories) ─────────────┼──►│
│  │ remote_url            TEXT                                  │   │
│  │ cache_tier            VARCHAR (redis, local, cloud)         │   │
│  │ cached_at             TIMESTAMPTZ                           │   │
│  │ expires_at            TIMESTAMPTZ                           │   │
│  │ access_count          INTEGER                               │   │
│  │ last_accessed         TIMESTAMPTZ                           │   │
│  │ checksum              TEXT                                  │   │
│  │ metadata              JSONB                                 │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                                                                     │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │              remote_repository_health                        │   │
│  ├─────────────────────────────────────────────────────────────┤   │
│  │ id                    UUID (PK)                             │   │
│  │ repository_id         UUID (FK → repositories)              │   │
│  │ status                VARCHAR (healthy, degraded, offline)  │   │
│  │ response_time_ms      INTEGER                               │   │
│  │ last_check            TIMESTAMPTZ                           │   │
│  │ error_message         TEXT                                  │   │
│  │ consecutive_failures  INTEGER                               │   │
│  └─────────────────────────────────────────────────────────────┘   │
│                                                                     │
│  Indexes:                                                           │
│  • idx_proxied_artifacts_repo      (repository_id)                 │
│  • idx_proxied_artifacts_expires   (expires_at)                    │
│  • idx_proxied_artifacts_access    (last_accessed DESC)            │
│  • idx_remote_health_repo          (repository_id)                 │
│  • idx_remote_health_check         (last_check DESC)               │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Error Handling Flow

```
┌─────────────────────────────────────────────────────────────────────┐
│                    Error Handling Strategy                          │
└────────────────────────────┬────────────────────────────────────────┘
                             │
                             ▼
                  ┌──────────────────┐
                  │  Request Failed  │
                  └────────┬─────────┘
                           │
        ┌──────────────────┴──────────────────┐
        ▼                                     ▼
┌──────────────────┐              ┌──────────────────┐
│ Transient Error? │              │ Permanent Error? │
│ (Network,        │              │ (404, Auth,      │
│  Timeout)        │              │  Invalid)        │
└────┬─────────────┘              └────┬─────────────┘
     │ YES                              │ YES
     ▼                                  ▼
┌──────────────────┐              ┌──────────────────┐
│ Retry Logic:     │              │ Return Error:    │
│ • Attempt 1      │              │ • Log error      │
│ • Wait 1s        │              │ • Update metrics │
│ • Attempt 2      │              │ • Return 404/401 │
│ • Wait 2s        │              │ • Don't retry    │
│ • Attempt 3      │              └──────────────────┘
│ • Wait 4s        │
└────┬─────────────┘
     │
     ▼
┌──────────────────┐
│ Success?         │
└────┬─────────────┘
     │
     ├─ YES ──► Return Response
     │
     └─ NO ───► ┌──────────────────┐
                │ Fallback Options │
                ├──────────────────┤
                │ 1. Serve stale   │
                │    cache if      │
                │    available     │
                │                  │
                │ 2. Check backup  │
                │    remote        │
                │                  │
                │ 3. Return 503    │
                │    (Service      │
                │    Unavailable)  │
                └──────────────────┘
```

---

## Configuration Files Structure

```
configs/
├── proxy/
│   ├── maven-central.json          # Maven Central proxy config
│   │   {
│   │     "upstream_url": "https://repo1.maven.org/maven2",
│   │     "cache_ttl": "24h",
│   │     "auth_type": "none"
│   │   }
│   │
│   ├── npmjs.json                  # npm Registry proxy config
│   │   {
│   │     "upstream_url": "https://registry.npmjs.org",
│   │     "cache_ttl": "1h",
│   │     "auth_type": "bearer"
│   │   }
│   │
│   ├── dockerhub.json              # Docker Hub proxy config
│   │   {
│   │     "upstream_url": "https://registry-1.docker.io",
│   │     "cache_ttl": "72h",
│   │     "auth_type": "basic"
│   │   }
│   │
│   └── pypi.json                   # PyPI proxy config
│       {
│         "upstream_url": "https://pypi.org",
│         "cache_ttl": "12h",
│         "auth_type": "none"
│       }
│
├── cache/
│   └── cache-config.json           # Cache configuration
│       {
│         "redis": {
│           "max_size_mb": 16384,
│           "eviction_policy": "lru"
│         },
│         "local": {
│           "max_size_gb": 500,
│           "base_path": "/data/cache"
│         },
│         "cloud": {
│           "provider": "s3",
│           "bucket": "securestor-cache"
│         }
│       }
│
└── policies/
    └── proxy_security.rego         # OPA security policies
        package proxy
        
        deny[msg] {
          input.artifact.scan_result.critical > 0
          msg := "Critical vulnerabilities found"
        }
```

This comprehensive set of diagrams provides visual guidance for implementing the Remote Proxy architecture in SecureStor!
