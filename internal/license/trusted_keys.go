package license

import (
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
)

// trustedKeyFiles holds the license-signing public keys compiled into the
// binary. See trustedkeys/README.md.
//
//go:embed trustedkeys
var trustedKeyFiles embed.FS

// embeddedTrustedKeys returns the compiled-in public keys by key ID.
func embeddedTrustedKeys() (map[string]string, error) {
	return trustedKeysFrom(trustedKeyFiles, "trustedkeys")
}

func trustedKeysFrom(fsys fs.FS, dir string) (map[string]string, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	keys := make(map[string]string)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".pem") {
			continue
		}
		keyID := strings.TrimSuffix(name, ".pem")
		if !validKeyID(keyID) {
			return nil, fmt.Errorf("trusted key file %q has an invalid key ID", name)
		}
		data, err := fs.ReadFile(fsys, path.Join(dir, name))
		if err != nil {
			return nil, err
		}
		keys[keyID] = string(data)
	}
	return keys, nil
}

// EnvTrustedKeysAllowed reports whether this build reads trusted keys from
// LICENSE_PUBLIC_KEY / LICENSE_PUBLIC_KEYS (only builds tagged licensedev).
func EnvTrustedKeysAllowed() bool { return envTrustedKeysAllowed }

// EnvTrustedKeysIgnored reports whether those variables are set but ignored
// because this is a production build.
func EnvTrustedKeysIgnored() bool {
	if envTrustedKeysAllowed {
		return false
	}
	return strings.TrimSpace(os.Getenv("LICENSE_PUBLIC_KEY")) != "" ||
		strings.TrimSpace(os.Getenv("LICENSE_PUBLIC_KEYS")) != ""
}

// TrustedKey describes one compiled-in signing key.
type TrustedKey struct {
	KeyID       string
	Bits        int
	Fingerprint string // SHA-256 of the DER public key, base64
}

// TrustedKeys lists the compiled-in signing keys, sorted by key ID.
func TrustedKeys() ([]TrustedKey, error) {
	pems, err := embeddedTrustedKeys()
	if err != nil {
		return nil, err
	}
	keys := make([]TrustedKey, 0, len(pems))
	for keyID, keyPEM := range pems {
		key, err := parseRSAPublicKey(keyPEM)
		if err != nil {
			return nil, fmt.Errorf("trusted key %q: %w", keyID, err)
		}
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(der)
		keys = append(keys, TrustedKey{KeyID: keyID, Bits: key.N.BitLen(), Fingerprint: base64.RawStdEncoding.EncodeToString(sum[:])})
	}
	slices.SortFunc(keys, func(a, b TrustedKey) int { return strings.Compare(a.KeyID, b.KeyID) })
	return keys, nil
}
