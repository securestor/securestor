package license

import (
	"github.com/google/uuid"
	"io/fs"
	"path"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// allowEnvTrustedKeys makes this test behave like a -tags licensedev build.
func allowEnvTrustedKeys(t *testing.T) {
	t.Helper()
	previous := envTrustedKeysAllowed
	envTrustedKeysAllowed = true
	t.Cleanup(func() { envTrustedKeysAllowed = previous })
}

func useProductionKeyPolicy(t *testing.T) {
	t.Helper()
	previous := envTrustedKeysAllowed
	envTrustedKeysAllowed = false
	t.Cleanup(func() { envTrustedKeysAllowed = previous })
}

// A customer who controls the environment must not be able to trust their
// own key and sign themselves a license.
func TestProductionBuildIgnoresEnvironmentKeys(t *testing.T) {
	useProductionKeyPolicy(t)
	t.Setenv("LICENSE_REVOCATION_FILE", "")
	t.Setenv("LICENSE_INSTALLATION_ID", "")
	priv, pub := testKeyPair(t)
	payload := enterprisePayload(time.Now().AddDate(1, 0, 0))
	payload.LicenseID = uuid.NewString()

	forgedV2, err := (&Verifier{}).GenerateLicenseV2(payload, "attacker", priv)
	if err != nil {
		t.Fatal(err)
	}
	forgedV1, err := (&Verifier{}).GenerateLicense(payload, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LICENSE_PUBLIC_KEY", pub)
	t.Setenv("LICENSE_PUBLIC_KEYS", `{"attacker":`+jsonString(pub)+`}`)

	if !EnvTrustedKeysIgnored() {
		t.Fatal("expected environment keys to be reported as ignored")
	}
	v := NewVerifier()
	for name, key := range map[string]string{"v2": forgedV2, "v1": forgedV1} {
		lic, err := v.ParseLicenseKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.VerifyLicense(lic); err == nil {
			t.Fatalf("%s license signed with an environment-supplied key was accepted", name)
		}
	}

	// The same key is accepted once compiled in (simulated with SetPublicKeys).
	trusted := &Verifier{}
	if err := trusted.SetPublicKeys(map[string]string{"attacker": pub}); err != nil {
		t.Fatal(err)
	}
	lic, _ := trusted.ParseLicenseKey(forgedV2)
	if err := trusted.VerifyLicense(lic); err != nil {
		t.Fatalf("license signed by a trusted key rejected: %v", err)
	}
}

func TestDevBuildReadsEnvironmentKeys(t *testing.T) {
	allowEnvTrustedKeys(t)
	t.Setenv("LICENSE_REVOCATION_FILE", "")
	t.Setenv("LICENSE_INSTALLATION_ID", "")
	t.Setenv("LICENSE_PUBLIC_KEYS", "")
	priv, pub := testKeyPair(t)
	payload := enterprisePayload(time.Now().AddDate(1, 0, 0))
	payload.LicenseID = uuid.NewString()
	key, err := (&Verifier{}).GenerateLicenseV2(payload, "default", priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LICENSE_PUBLIC_KEY", pub)
	if EnvTrustedKeysIgnored() {
		t.Fatal("dev build should not report environment keys as ignored")
	}
	v := NewVerifier()
	lic, _ := v.ParseLicenseKey(key)
	if err := v.VerifyLicense(lic); err != nil {
		t.Fatalf("dev build rejected a license signed by LICENSE_PUBLIC_KEY: %v", err)
	}
}

func TestTrustedKeysFromDirectory(t *testing.T) {
	_, pub := testKeyPair(t)
	keys, err := trustedKeysFrom(fstest.MapFS{
		"keys/2026-q4.pem": {Data: []byte(pub)},
		"keys/README.md":   {Data: []byte("not a key")},
		"keys/sub/x.pem":   {Data: []byte(pub)},
	}, "keys")
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys["2026-q4"] != pub {
		t.Fatalf("unexpected keys: %v", keys)
	}
	if _, err := trustedKeysFrom(fstest.MapFS{"keys/bad id.pem": {Data: []byte(pub)}}, "keys"); err == nil {
		t.Fatal("invalid key ID file name was accepted")
	}
	// The real compiled-in directory must load (it may be empty).
	if _, err := embeddedTrustedKeys(); err != nil {
		t.Fatalf("compiled-in keys failed to load: %v", err)
	}
}

// Everything in trustedkeys/ ends up in the released binary, so a private key
// saved there by mistake would be handed to every customer.
func TestCompiledInKeysArePublicKeys(t *testing.T) {
	err := fs.WalkDir(trustedKeyFiles, "trustedkeys", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := fs.ReadFile(trustedKeyFiles, name)
		if err != nil {
			return err
		}
		if path.Ext(name) != ".pem" && path.Base(name) != "README.md" {
			t.Errorf("%s does not belong here", name)
		}
		if strings.Contains(string(data), "PRIVATE KEY-----") {
			t.Errorf("%s contains a PRIVATE key: remove it and stop using that key", name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TrustedKeys(); err != nil {
		t.Fatal(err)
	}
}

func jsonString(s string) string {
	out := []byte{'"'}
	for _, r := range s {
		switch r {
		case '\n':
			out = append(out, '\\', 'n')
		case '"', '\\':
			out = append(out, '\\', byte(r))
		default:
			out = append(out, string(r)...)
		}
	}
	return string(append(out, '"'))
}
