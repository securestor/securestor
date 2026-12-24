#!/bin/bash
# Generate TLS certificates for SecureStor
# This script creates self-signed certificates for development and testing
# For production, use certificates from a trusted CA (Let's Encrypt, etc.)

set -e

CERTS_DIR="${CERTS_DIR:-./certs}"
DOMAIN="${DOMAIN:-securestor.io}"
DAYS="${DAYS:-3650}"

echo "🔐 Generating TLS certificates for SecureStor..."
echo "   Domain: $DOMAIN"
echo "   Validity: $DAYS days"
echo "   Output: $CERTS_DIR"

# Create certs directory
mkdir -p "$CERTS_DIR"

# Generate CA key and certificate (for mTLS)
echo ""
echo "📋 Step 1: Generating Certificate Authority (CA)..."
openssl genrsa -out "$CERTS_DIR/ca-key.pem" 4096

openssl req -new -x509 -days "$DAYS" -key "$CERTS_DIR/ca-key.pem" \
    -out "$CERTS_DIR/ca-cert.pem" \
    -subj "/C=US/ST=California/L=SanFrancisco/O=SecureStor/OU=Security/CN=SecureStor-CA"

# Generate server key and CSR
echo ""
echo "📋 Step 2: Generating server certificate..."
openssl genrsa -out "$CERTS_DIR/server-key.pem" 4096

openssl req -new -key "$CERTS_DIR/server-key.pem" \
    -out "$CERTS_DIR/server.csr" \
    -subj "/C=US/ST=California/L=SanFrancisco/O=SecureStor/OU=API/CN=$DOMAIN"

# Create extensions file for SAN
cat > "$CERTS_DIR/server-ext.cnf" <<EOF
subjectAltName = DNS:$DOMAIN,DNS:localhost,DNS:*.securestor.io,IP:127.0.0.1
extendedKeyUsage = serverAuth
EOF

# Sign server certificate with CA
openssl x509 -req -days "$DAYS" \
    -in "$CERTS_DIR/server.csr" \
    -CA "$CERTS_DIR/ca-cert.pem" \
    -CAkey "$CERTS_DIR/ca-key.pem" \
    -CAcreateserial \
    -out "$CERTS_DIR/server-cert.pem" \
    -extfile "$CERTS_DIR/server-ext.cnf"

# Generate client certificates for mTLS (for internal service-to-service communication)
echo ""
echo "📋 Step 3: Generating client certificate for mTLS..."
openssl genrsa -out "$CERTS_DIR/client-key.pem" 4096

openssl req -new -key "$CERTS_DIR/client-key.pem" \
    -out "$CERTS_DIR/client.csr" \
    -subj "/C=US/ST=California/L=SanFrancisco/O=SecureStor/OU=Services/CN=securestor-client"

# Create extensions file for client
cat > "$CERTS_DIR/client-ext.cnf" <<EOF
extendedKeyUsage = clientAuth
EOF

# Sign client certificate with CA
openssl x509 -req -days "$DAYS" \
    -in "$CERTS_DIR/client.csr" \
    -CA "$CERTS_DIR/ca-cert.pem" \
    -CAkey "$CERTS_DIR/ca-key.pem" \
    -CAcreateserial \
    -out "$CERTS_DIR/client-cert.pem" \
    -extfile "$CERTS_DIR/client-ext.cnf"

# Generate DH parameters for perfect forward secrecy
echo ""
echo "📋 Step 4: Generating Diffie-Hellman parameters (this may take a while)..."
openssl dhparam -out "$CERTS_DIR/dhparam.pem" 2048

# Create combined certificate chain
cat "$CERTS_DIR/server-cert.pem" "$CERTS_DIR/ca-cert.pem" > "$CERTS_DIR/cert-chain.pem"

# Create combined client certificate
cat "$CERTS_DIR/client-cert.pem" "$CERTS_DIR/client-key.pem" > "$CERTS_DIR/client-combined.pem"

# Set proper permissions
chmod 600 "$CERTS_DIR"/*-key.pem
chmod 644 "$CERTS_DIR"/*-cert.pem "$CERTS_DIR"/ca-cert.pem "$CERTS_DIR"/dhparam.pem

# Clean up temporary files
rm -f "$CERTS_DIR"/*.csr "$CERTS_DIR"/*.srl "$CERTS_DIR"/*-ext.cnf

echo ""
echo "✅ Certificate generation complete!"
echo ""
echo "📄 Generated files:"
echo "   CA Certificate:      $CERTS_DIR/ca-cert.pem"
echo "   CA Private Key:      $CERTS_DIR/ca-key.pem"
echo "   Server Certificate:  $CERTS_DIR/server-cert.pem"
echo "   Server Private Key:  $CERTS_DIR/server-key.pem"
echo "   Certificate Chain:   $CERTS_DIR/cert-chain.pem"
echo "   Client Certificate:  $CERTS_DIR/client-cert.pem"
echo "   Client Private Key:  $CERTS_DIR/client-key.pem"
echo "   Client Combined:     $CERTS_DIR/client-combined.pem"
echo "   DH Parameters:       $CERTS_DIR/dhparam.pem"
echo ""
echo "🔍 To verify certificates:"
echo "   openssl x509 -in $CERTS_DIR/server-cert.pem -text -noout"
echo "   openssl verify -CAfile $CERTS_DIR/ca-cert.pem $CERTS_DIR/server-cert.pem"
echo ""
echo "⚠️  Note: These are self-signed certificates for development/testing."
echo "   For production, use certificates from a trusted CA (Let's Encrypt, DigiCert, etc.)"
echo ""
echo "🚀 Next steps:"
echo "   1. Update nginx-ha.conf to enable HTTPS"
echo "   2. Restart nginx: docker-compose --profile ha restart nginx-lb"
echo "   3. Test HTTPS: curl -k https://localhost/health"
