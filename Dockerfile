# The server. The programs are static, so this stage may use a newer Alpine than
# the others: Go images are only updated for the two latest Alpine versions.
FROM golang:1.27-alpine3.24 AS server

WORKDIR /app

# Copy go mod files
COPY go.mod go.sum ./
# Go does not retry when a connection drops; each attempt continues the last one
RUN for try in 1 2 3 4 5; do go mod download && exit 0; echo "download interrupted, attempt $try of 5"; sleep 5; done; exit 1

# Copy source code
COPY . .

# Build the application
# -s -w drops the symbol tables (stack traces keep function names and lines)
# GO_BUILD_TAGS=licensedev makes a TEST image that also trusts license keys
# from LICENSE_PUBLIC_KEY (sample licenses). Never set it for a release.
ARG GO_BUILD_TAGS=""
# The release, such as 0.1.0: in the logs, the API description and Platform Admin
ARG VERSION=""
ENV LDFLAGS="-s -w -X github.com/securestor/securestor/internal/logger.version=${VERSION}"
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -tags "${GO_BUILD_TAGS}" -ldflags="${LDFLAGS}" -o main ./cmd/api
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="${LDFLAGS}" -o migrate ./cmd/migrate
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="${LDFLAGS}" -o blobcopy ./cmd/blobcopy
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="${LDFLAGS}" -o scan-worker ./cmd/scan-worker

# The scanners. Same Alpine version as the runtime stage, because the Python
# tools only work with the Python version they were installed with.
FROM alpine:3.22 AS builder

WORKDIR /app

# Install dependencies for building and tools
RUN apk update && apk upgrade && apk add --no-cache \
    git \
    curl \
    python3 \
    py3-pip \
    gcc \
    g++ \
    musl-dev \
    python3-dev \
    libffi-dev \
    openssl-dev \
    cargo \
    rust \
    make \
    nodejs \
    npm

COPY scripts/docker-retry.sh /usr/local/bin/retry

# Security tool versions. Every tool is pinned: bump these deliberately, never "latest".
# Every download is checked against a pinned SHA-256 (from the release's
# checksums file); nothing is piped to a shell.
# Set by Docker. No default here: it would win, and ARM images would get programs for Intel
ARG TARGETARCH
ARG SYFT_VERSION=v1.57.2
ARG GRYPE_VERSION=v0.122.1
ARG TRIVY_VERSION=v0.77.0
# Release checksums (from each release's checksums.txt); update with the versions
ARG SYFT_SHA256_AMD64=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
ARG SYFT_SHA256_ARM64=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
ARG GRYPE_SHA256_AMD64=f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538
ARG GRYPE_SHA256_ARM64=819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
ARG OSV_SCANNER_VERSION=v2.7.1
ARG OSV_SCANNER_SHA256_AMD64=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
ARG OSV_SCANNER_SHA256_ARM64=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81
ARG COSIGN_VERSION=v3.1.6
ARG COSIGN_SHA256_AMD64=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
ARG COSIGN_SHA256_ARM64=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334
ARG TRUFFLEHOG_VERSION=3.100.1
ARG TRUFFLEHOG_SHA256_AMD64=b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69
ARG TRUFFLEHOG_SHA256_ARM64=017b4f2124199c164579caff85c07839be1c79f6e5908b0f1dd3bccc775c6452
ARG CDXGEN_VERSION=12.9.3
ARG BLINT_VERSION=4.1.1

# Syft, Grype and Trivy: release archives checked against pinned SHA-256
# sums (no install scripts piped to a shell)
RUN case "${TARGETARCH}" in \
      amd64) SYFT_SUM="${SYFT_SHA256_AMD64}"; GRYPE_SUM="${GRYPE_SHA256_AMD64}"; TRIVY_SUM="${TRIVY_SHA256_AMD64}"; TRIVY_ARCH=64bit ;; \
      arm64) SYFT_SUM="${SYFT_SHA256_ARM64}"; GRYPE_SUM="${GRYPE_SHA256_ARM64}"; TRIVY_SUM="${TRIVY_SHA256_ARM64}"; TRIVY_ARCH=ARM64 ;; \
      *) echo "unsupported arch ${TARGETARCH}" && exit 1 ;; esac && \
    fetch() { retry fetch "$1" "$2" /tmp/tool.tgz && tar -xzf /tmp/tool.tgz -C /usr/local/bin "$3" && rm /tmp/tool.tgz; } && \
    fetch "https://github.com/anchore/syft/releases/download/${SYFT_VERSION}/syft_${SYFT_VERSION#v}_linux_${TARGETARCH}.tar.gz" "${SYFT_SUM}" syft && \
    fetch "https://github.com/anchore/grype/releases/download/${GRYPE_VERSION}/grype_${GRYPE_VERSION#v}_linux_${TARGETARCH}.tar.gz" "${GRYPE_SUM}" grype && \
    fetch "https://github.com/aquasecurity/trivy/releases/download/${TRIVY_VERSION}/trivy_${TRIVY_VERSION#v}_Linux-${TRIVY_ARCH}.tar.gz" "${TRIVY_SUM}" trivy && \
    chmod 0755 /usr/local/bin/syft /usr/local/bin/grype /usr/local/bin/trivy

# Cosign: signature verification for embedded/IoT artifacts
RUN case "${TARGETARCH}" in \
      amd64) SUM="${COSIGN_SHA256_AMD64}" ;; arm64) SUM="${COSIGN_SHA256_ARM64}" ;; \
      *) echo "unsupported arch ${TARGETARCH}" && exit 1 ;; esac && \
    retry fetch "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-${TARGETARCH}" "${SUM}" /usr/local/bin/cosign && \
    chmod +x /usr/local/bin/cosign

# OSV-Scanner
RUN case "${TARGETARCH}" in \
      amd64) SUM="${OSV_SCANNER_SHA256_AMD64}" ;; arm64) SUM="${OSV_SCANNER_SHA256_ARM64}" ;; \
      *) echo "unsupported arch ${TARGETARCH}" && exit 1 ;; esac && \
    retry fetch "https://github.com/google/osv-scanner/releases/download/${OSV_SCANNER_VERSION}/osv-scanner_linux_${TARGETARCH}" "${SUM}" /usr/local/bin/osv-scanner && \
    chmod +x /usr/local/bin/osv-scanner

# TruffleHog
RUN case "${TARGETARCH}" in \
      amd64) SUM="${TRUFFLEHOG_SHA256_AMD64}" ;; arm64) SUM="${TRUFFLEHOG_SHA256_ARM64}" ;; \
      *) echo "unsupported arch ${TARGETARCH}" && exit 1 ;; esac && \
    retry fetch "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${TARGETARCH}.tar.gz" "${SUM}" /tmp/trufflehog.tar.gz && \
    tar -xzf /tmp/trufflehog.tar.gz -C /usr/local/bin trufflehog && \
    rm /tmp/trufflehog.tar.gz

# Install cdxgen for SBOM generation
RUN retry run npm install -g --prefix /opt/cdxgen "@cyclonedx/cdxgen@${CDXGEN_VERSION}"

# Install Python security tools (simplified for compatibility with Python 3.12)
RUN retry run pip3 install --no-cache-dir --target /opt/python-tools \
    owasp-depscan==6.3.2 \
    bandit==1.9.4 \
    PyYAML \
    requests \
    click \
    wheel \
    setuptools

# Keep Blint's Python dependencies isolated from the other scanning tools.
RUN python3 -m venv /opt/blint && \
    retry run /opt/blint/bin/pip install --no-cache-dir "blint==${BLINT_VERSION}" && \
    /opt/blint/bin/blint --help >/dev/null

# Create Python tool wrapper scripts (keep original executables, just add PATH)
RUN mkdir -p /opt/python-tools/bin && \
    echo '#!/bin/bash\nexport PYTHONPATH="/opt/python-tools:$PYTHONPATH"\npython3 -m depscan "$@"' > /opt/python-tools/bin/depscan-wrapper && \
    chmod +x /opt/python-tools/bin/depscan-wrapper

# Runtime stage
FROM alpine:3.22

# Java and Maven let cdxgen resolve a POM's full dependency tree for Maven
# SBOMs. Sites that host no Maven artifacts can leave them out
# (--build-arg INCLUDE_JAVA=false saves a few hundred MB).
ARG INCLUDE_JAVA=true

# Runtime dependencies: Python and Node.js for the scanners, ClamAV, and
# su-exec to drop root after fixing volume ownership (see the entrypoint), and
# pg_dump/pg_restore for backups (17 reads servers 12 and later).
RUN apk upgrade --no-cache && apk add --no-cache \
    ca-certificates \
    python3 \
    py3-pip \
    nodejs \
    npm \
    clamav \
    clamav-daemon \
    freshclam \
    su-exec \
    postgresql17-client && \
    if [ "${INCLUDE_JAVA}" = "true" ]; then apk add --no-cache maven openjdk11; fi

# The API runs as this unprivileged user, never as root.
RUN addgroup -S -g 1000 securestor && \
    adduser -S -D -u 1000 -G securestor -h /home/securestor -s /sbin/nologin securestor && \
    mkdir -p /app/storage /app/data /app/logs /app/configs /app/cache/grype /app/cache/depscan /data /work && \
    chown -R securestor:securestor /app /var/lib/clamav /data /work

# Scanner databases. Grype's vulnerability DB is downloaded once at start-up
# (internal/scanner/grype_db.go) into a directory worth mounting as a volume,
# so a restart does not download it again. The same goes for dep-scan's, about
# 5 GB (internal/scanner/depscan_db.go; DEPSCAN_DB=off leaves it out). ClamAV signatures live in
# /var/lib/clamav and are kept current by freshclam (see the entrypoint).
ENV GRYPE_DB_CACHE_DIR=/app/cache/grype \
    DEPSCAN_DB_DIR=/app/cache/depscan \
    CLAMAV_DATABASE_PATH=/var/lib/clamav

WORKDIR /app

# Copy the server programs
COPY --from=server /app/main /app/main
COPY --from=server /app/migrate /app/migrate
COPY --from=server /app/blobcopy /app/blobcopy
# Runs scanners in a separate container (SCAN_EXECUTION=worker, see
# docs/SCAN_WORKERS.md): the same image, started with this program
COPY --from=server /app/scan-worker /app/scan-worker

# License of SecureStor itself; the scanners below have their own
COPY LICENSE NOTICE /usr/share/licenses/securestor/

# Copy all security scanning tools
COPY --from=builder /usr/local/bin/syft /usr/local/bin/
COPY --from=builder /usr/local/bin/grype /usr/local/bin/
COPY --from=builder /usr/local/bin/trivy /usr/local/bin/
COPY --from=builder /usr/local/bin/cosign /usr/local/bin/
COPY --from=builder /usr/local/bin/osv-scanner /usr/local/bin/
COPY --from=builder /usr/local/bin/trufflehog /usr/local/bin/
COPY --from=builder /opt/cdxgen /opt/cdxgen
COPY --from=builder /opt/python-tools /opt/python-tools
COPY --from=builder /opt/blint /opt/blint

# Add Python tools to PATH and create symlinks
ENV PYTHONPATH="/opt/python-tools"
ENV PATH="/opt/python-tools/bin:/opt/cdxgen/bin:/usr/local/bin:$PATH"

# Create symlinks for Python tools. The copied scanner binaries are already
# executable: never chmod them here, since changing a file from an earlier
# layer stores a second full copy of it (that cost 461 MB).
RUN ln -sf /opt/python-tools/bin/depscan /usr/local/bin/depscan && \
    printf '#!/bin/sh\nunset PYTHONPATH\nexec /opt/blint/bin/blint "$@"\n' > /usr/local/bin/blint && \
    chmod +x /usr/local/bin/blint

# Health check script for security tools
RUN echo '#!/bin/sh' > /usr/local/bin/security-tools-health && \
    echo 'echo "=== Security Tools Health Check ==="' >> /usr/local/bin/security-tools-health && \
    echo 'echo ""' >> /usr/local/bin/security-tools-health && \
    echo 'echo -n "Syft: " && syft --version && echo "✓ OK" || echo "✗ FAILED"' >> /usr/local/bin/security-tools-health && \
    echo 'echo -n "Grype: " && grype version 2>/dev/null | head -n1 && echo "✓ OK" || echo "✗ FAILED"' >> /usr/local/bin/security-tools-health && \
    echo 'echo -n "Trivy: " && trivy --version 2>/dev/null | head -n1 && echo "✓ OK" || echo "✗ FAILED"' >> /usr/local/bin/security-tools-health && \
    echo 'echo -n "OSV-Scanner: " && osv-scanner --version 2>/dev/null && echo "✓ OK" || echo "✗ FAILED"' >> /usr/local/bin/security-tools-health && \
    echo 'echo -n "TruffleHog: " && trufflehog --version 2>/dev/null && echo "✓ OK" || echo "✗ FAILED"' >> /usr/local/bin/security-tools-health && \
    echo 'echo -n "Bandit: " && bandit --version 2>/dev/null | grep "^bandit" && echo "✓ OK" || echo "✗ FAILED"' >> /usr/local/bin/security-tools-health && \
    echo 'echo -n "Cosign: " && cosign version 2>/dev/null | grep "^GitVersion" && echo "✓ OK" || echo "✗ FAILED"' >> /usr/local/bin/security-tools-health && \
    echo 'echo -n "DepScan: " && python3 -c "import depscan; print(\"Available\")" 2>/dev/null && echo "✓ OK" || echo "✗ FAILED"' >> /usr/local/bin/security-tools-health && \
    echo 'echo -n "Blint: " && blint --help >/dev/null 2>&1 && echo "✓ OK" || echo "✗ FAILED"' >> /usr/local/bin/security-tools-health && \
    echo 'echo -n "CDXGen: " && cdxgen --version 2>/dev/null && echo "✓ OK" || echo "✗ FAILED"' >> /usr/local/bin/security-tools-health && \
    echo 'echo -n "ClamAV: " && clamscan --version 2>/dev/null | head -n1 && echo "✓ OK" || echo "✗ FAILED"' >> /usr/local/bin/security-tools-health && \
    echo 'echo ""' >> /usr/local/bin/security-tools-health && \
    echo 'echo "=== All Security Tools Ready ==="' >> /usr/local/bin/security-tools-health && \
    chmod +x /usr/local/bin/security-tools-health

# Expose port
EXPOSE 8080

# Starts as root only to hand the storage volumes to the securestor user
# (first start after an upgrade), then runs the API as that user.
COPY --chmod=0755 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["/app/main"]