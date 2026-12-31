#!/bin/bash

# Regression test for issue #82: setup_keycloak.sh must be valid bash, and it
# must finish when the realm and client already exist (their creation requests
# fail). The run uses stub curl and jq, so no Keycloak is needed.

script_dir="$(cd "$(dirname "$0")" && pwd)"
target="$script_dir/setup_keycloak.sh"

if ! err=$(bash -n "$target" 2>&1); then
    echo "FAIL: bash -n reports a syntax error in setup_keycloak.sh: $err"
    exit 1
fi

stubs="$(mktemp -d)"
trap 'rm -rf "$stubs"' EXIT

cat > "$stubs/curl" <<'EOF'
#!/bin/bash
for arg in "$@"; do
    case "$arg" in
        */health/ready) exit 0 ;;
        */protocol/openid-connect/token) echo '{"access_token":"t"}'; exit 0 ;;
        http://localhost:8080/admin/realms) exit 7 ;;
        http://localhost:8080/admin/realms/securestor-test/clients) exit 7 ;;
    esac
done
exit 0
EOF

cat > "$stubs/jq" <<'EOF'
#!/bin/bash
cat > /dev/null
echo t
EOF

chmod +x "$stubs/curl" "$stubs/jq"

if ! out=$(PATH="$stubs:$PATH" bash "$target" 2>&1); then
    echo "FAIL: setup_keycloak.sh exits early when the realm or client already exists: $(echo "$out" | tail -n 3)"
    exit 1
fi

for expected in "Realm may already exist" "Client may already exist" "Next Steps:" "SETUP COMPLETE"; do
    if ! grep -q "$expected" <<< "$out"; then
        echo "FAIL: setup_keycloak.sh output does not contain: $expected"
        exit 1
    fi
done

echo "PASS: setup_keycloak.sh parses and completes when the realm and client already exist"
