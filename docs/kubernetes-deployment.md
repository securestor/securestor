# Kubernetes Deployment Guide

This guide covers deploying SecureStor on Kubernetes for production-grade, scalable deployments.

> **📝 Note:** For local development and testing with minikube, see the [Kubernetes Local Setup Guide](kubernetes-local-setup.md).

## Table of Contents

- [Prerequisites](#prerequisites)
- [Architecture Overview](#architecture-overview)
- [Quick Start](#quick-start)
- [Production Deployment](#production-deployment)
- [Scaling](#scaling)
- [Monitoring](#monitoring)
- [Backup & Disaster Recovery](#backup--disaster-recovery)
- [Troubleshooting](#troubleshooting)

## Prerequisites

### Cluster Requirements

**Minimum Cluster:**
- Kubernetes 1.24+
- 3 worker nodes
- 4 CPU cores per node
- 8 GB RAM per node
- 100 GB storage per node
- LoadBalancer service support (or Ingress controller)

**Recommended Production Cluster:**
- Kubernetes 1.26+
- 5+ worker nodes
- 8 CPU cores per node
- 16 GB RAM per node
- 500 GB SSD storage per node
- LoadBalancer or Ingress controller
- StorageClass with dynamic provisioning
- Monitoring stack (Prometheus/Grafana)

### Tools Required

```bash
# kubectl
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
sudo install -o root -g root -m 0755 kubectl /usr/local/bin/kubectl

# helm (optional but recommended)
curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

# kustomize (optional)
curl -s "https://raw.githubusercontent.com/kubernetes-sigs/kustomize/master/hack/install_kustomize.sh" | bash
```

## Architecture Overview

```
┌─────────────────────────────────────────────┐
│           Ingress Controller                │
│  (nginx-ingress / traefik / istio)         │
└──────────────────┬──────────────────────────┘
                   │
        ┌──────────┴──────────┐
        ▼                     ▼
┌───────────────┐    ┌───────────────┐
│   Frontend    │    │   API Server  │
│  (3 replicas) │    │  (3 replicas) │
└───────┬───────┘    └───────┬───────┘
        │                    │
        └────────┬───────────┘
                 │
        ┌────────┴────────┐
        ▼                 ▼
┌──────────────┐   ┌──────────────┐
│  PostgreSQL  │   │    Redis     │
│ StatefulSet  │   │ StatefulSet  │
│ (Primary +   │   │  (Sentinel   │
│  Replicas)   │   │   Cluster)   │
└──────────────┘   └──────────────┘
        │                 │
        ▼                 ▼
┌──────────────┐   ┌──────────────┐
│ PersistentVC │   │ PersistentVC │
└──────────────┘   └──────────────┘
```

## Quick Start

The production Kustomize deployment uses managed PostgreSQL and Vault-backed secrets. Install the External Secrets Operator, configure the Vault Kubernetes role and SecretStore, and provision the managed database with a CA certificate before deploying. Do not create credentials with `kubectl --from-literal` or store them in manifests.

The `tenant-secrets.yaml` ExternalSecrets expect these Vault properties:

| Vault path | Required properties |
| --- | --- |
| `securestor/production/database` | `url`, `replica_url`, `ca_crt`, `host`, `port`, `name`, `username`, `password`, `replication_username`, `replication_password` |
| `securestor/production/redis` | `url`, `password` |
| `securestor/production/auth` | `jwt_secret` |
| `securestor/production/encryption` | `mode`, `aws_key_id` |
| `securestor/production/keycloak` | `admin_username`, `admin_password`, `database_url` |
| `securestor/production/tenants` | `admin_email`, `admin_username`, `admin_password_hash`, `admin_first_name`, `admin_last_name` |

`url`, `replica_url`, and the Keycloak JDBC `database_url` must enable PostgreSQL certificate and hostname verification with `sslmode=verify-full` and `sslrootcert=/etc/ssl/postgres/ca.crt`. The database certificate must cover the hostname in each URL. Vault must provide the CA certificate as `postgres-ca.crt`. The API validates its configured primary and replica URLs before opening a database connection; put their hostnames in the URL authority, not a `host` query parameter. The optional tenant initialization job mounts the same CA and requires a single TCP host and verified TLS. The API does not validate Keycloak's JDBC configuration; production release remains blocked until all database clients enforce verified TLS.

Apply the production resources after the Vault records are configured:

```bash
kubectl apply -k ./k8s
kubectl rollout status deployment/api -n securestor-production
kubectl get pods,externalsecrets -n securestor-production
```

The Kustomization intentionally excludes `k8s/postgres.yaml`; that bundled StatefulSet is development-only. Production requires a managed PostgreSQL service with TLS. The Keycloak database URL is also supplied by Vault and must use verified TLS.

## Production Deployment

### Managed PostgreSQL

Production workloads use the managed PostgreSQL service configured in Vault. Do not deploy the bundled `k8s/postgres.yaml` StatefulSets in production; they are not included by the production Kustomization and do not provide the production TLS contract. Database credentials and the CA certificate are mounted or injected from the `securestor-secrets` Secret created by External Secrets.

### Redis StatefulSet with Sentinel

The production manifest uses the Redis Sentinel deployment in [k8s/redis.yaml](../k8s/redis.yaml). Redis credentials are synchronized from Vault into `securestor-secrets`; the manifest contains no password defaults. Keep Redis endpoints private to the application namespace and use the Vault-provided URL in production.

### API Deployment

The production API manifest is [k8s/api.yaml](../k8s/api.yaml). Database, Redis, JWT, and KMS settings are read from the Vault-synchronized `securestor-secrets` Kubernetes Secret. The database CA is mounted read-only at `/etc/ssl/postgres`; the database URLs must reference that file and use `sslmode=verify-full`. Production startup fails closed if JWT, KMS, or database TLS settings are insecure.

### Frontend Deployment

Create `k8s/frontend.yaml`:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: securestor-frontend
  namespace: securestor
spec:
  replicas: 3
  selector:
    matchLabels:
      app: securestor-frontend
  template:
    metadata:
      labels:
        app: securestor-frontend
    spec:
      containers:
      - name: frontend
        image: securestor/frontend:latest
        ports:
        - containerPort: 80
          name: http
        env:
        - name: API_BASE_URL
          value: "http://securestor-api:8080"
        resources:
          requests:
            memory: "256Mi"
            cpu: "250m"
          limits:
            memory: "512Mi"
            cpu: "500m"
        livenessProbe:
          httpGet:
            path: /
            port: 80
          initialDelaySeconds: 10
          periodSeconds: 10
        readinessProbe:
          httpGet:
            path: /
            port: 80
          initialDelaySeconds: 5
          periodSeconds: 5
---
apiVersion: v1
kind: Service
metadata:
  name: securestor-frontend
  namespace: securestor
spec:
  selector:
    app: securestor-frontend
  ports:
  - port: 80
    targetPort: 80
  type: LoadBalancer
```

### Ingress Configuration

Create `k8s/ingress.yaml`:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: securestor-ingress
  namespace: securestor
  annotations:
    cert-manager.io/cluster-issuer: "letsencrypt-prod"
    nginx.ingress.kubernetes.io/proxy-body-size: "5000m"
    nginx.ingress.kubernetes.io/proxy-read-timeout: "600"
    nginx.ingress.kubernetes.io/proxy-send-timeout: "600"
spec:
  ingressClassName: nginx
  tls:
  - hosts:
    - registry.yourcompany.com
    secretName: securestor-tls
  rules:
  - host: registry.yourcompany.com
    http:
      paths:
      - path: /api
        pathType: Prefix
        backend:
          service:
            name: securestor-api
            port:
              number: 8080
      - path: /
        pathType: Prefix
        backend:
          service:
            name: securestor-frontend
            port:
              number: 80
```

### Storage Configuration

Create `k8s/storage.yaml`:

```yaml
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: fast-ssd
provisioner: kubernetes.io/aws-ebs  # or gce-pd, azure-disk
parameters:
  type: gp3
  iops: "3000"
  throughput: "125"
allowVolumeExpansion: true
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: artifacts-pvc
  namespace: securestor
spec:
  accessModes:
  - ReadWriteMany  # For shared access across API pods
  storageClassName: fast-ssd
  resources:
    requests:
      storage: 500Gi
```

## Scaling

### Horizontal Pod Autoscaling

```yaml
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: securestor-api-hpa
  namespace: securestor
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: securestor-api
  minReplicas: 3
  maxReplicas: 10
  metrics:
  - type: Resource
    resource:
      name: cpu
      target:
        type: Utilization
        averageUtilization: 70
  - type: Resource
    resource:
      name: memory
      target:
        type: Utilization
        averageUtilization: 80
```

### Manual Scaling

Scale the API and frontend through their Deployments as needed. PostgreSQL is managed externally in production; scale and fail over that service through its provider rather than creating or scaling an in-cluster StatefulSet.

## Monitoring

### Prometheus ServiceMonitor

```yaml
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: securestor-api
  namespace: securestor
spec:
  selector:
    matchLabels:
      app: securestor-api
  endpoints:
  - port: http
    path: /metrics
    interval: 30s
```

### Key Metrics to Monitor

```bash
# API metrics
securestor_api_requests_total
securestor_api_request_duration_seconds
securestor_api_errors_total

# Storage metrics
securestor_storage_used_bytes
securestor_storage_available_bytes
securestor_artifact_count

# Scanner metrics
securestor_scans_total
securestor_vulnerabilities_found
securestor_scan_duration_seconds
```

## Backup & Disaster Recovery

### Velero Backup

```bash
# Install Velero
velero install \
  --provider aws \
  --plugins velero/velero-plugin-for-aws:v1.7.0 \
  --bucket securestor-backups \
  --backup-location-config region=us-east-1

# Create backup schedule
velero schedule create securestor-daily \
  --schedule="0 2 * * *" \
  --include-namespaces securestor \
  --ttl 720h0m0s

# Manual backup
velero backup create securestor-backup-$(date +%Y%m%d) \
  --include-namespaces securestor

# Restore from backup
velero restore create --from-backup securestor-backup-20260107
```

## Troubleshooting

### Common Issues

```bash
# Check pod status
kubectl get pods -n securestor-production

# View pod logs
kubectl logs -f deployment/securestor-api -n securestor-production

# Describe pod for events
kubectl describe pod <pod-name> -n securestor-production

# Check resource usage
kubectl top pods -n securestor-production
kubectl top nodes

# Debug pod
kubectl exec -it <pod-name> -n securestor-production -- /bin/sh
```

### Useful Commands

```bash
# Restart deployment
kubectl rollout restart deployment/securestor-api -n securestor-production

# Check rollout status
kubectl rollout status deployment/securestor-api -n securestor-production

# View deployment history
kubectl rollout history deployment/securestor-api -n securestor-production

# Rollback deployment
kubectl rollout undo deployment/securestor-api -n securestor-production
```

---

**Next Steps:**
- [Kubernetes Local Setup](kubernetes-local-setup.md) - Local development with minikube
- [Production Hardening Guide](production-hardening.md)
