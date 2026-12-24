package license

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKeyPair(t *testing.T) (privPEM, pubPEM string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	return
}

func enterprisePayload(expires time.Time) LicensePayload {
	tenants, users, repos := 50, 5000, 1000
	storage, artifacts := int64(51200), int64(10000000)
	return LicensePayload{
		LicenseID:       "7b1c1f0e-3d2a-4c55-9a43-5f7a1e2d9c10",
		CustomerName:    "Contoso Financial Services (TEST)",
		CustomerEmail:   "licensing@contoso.example",
		DeploymentScope: DeploymentSelfHosted,
		FeatureTier:     TierEnterprise,
		EnabledFeatures: []string{"external_kms", "sso", "scim_provisioning", "ha_replication", "compliance_reports"},
		MaxTenants:      &tenants,
		MaxNodes:        6,
		MaxStorageGB:    &storage,
		MaxArtifacts:    &artifacts,
		MaxUsers:        &users,
		MaxRepositories: &repos,
		IssuedAt:        time.Now().UTC().Add(-time.Hour).Format(time.RFC3339),
		ExpiresAt:       expires.UTC().Format(time.RFC3339),
		Issuer:          "SecureStor Licensing CA (TEST)",
		LicenseType:     LicenseCommercial,
	}
}

func verifierFor(t *testing.T, pubPEM string) *Verifier {
	t.Helper()
	v := &Verifier{}
	if err := v.SetPublicKey(pubPEM); err != nil {
		t.Fatal(err)
	}
	return v
}

func verifierForKeyID(t *testing.T, keyID, pubPEM string) *Verifier {
	t.Helper()
	v := &Verifier{}
	if err := v.SetPublicKeys(map[string]string{keyID: pubPEM}); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestEnterpriseLicense_SignVerifyAndRejectTampering(t *testing.T) {
	priv, pub := testKeyPair(t)
	_, otherPub := testKeyPair(t)

	payload := enterprisePayload(time.Now().AddDate(1, 0, 0))
	if err := ValidateLicensePayload(payload); err != nil {
		t.Fatal(err)
	}
	key, err := (&Verifier{}).GenerateLicense(payload, priv)
	if err != nil {
		t.Fatal(err)
	}

	v := verifierFor(t, pub)
	lic, err := v.ParseLicenseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyLicense(lic); err != nil {
		t.Fatalf("valid license rejected: %v", err)
	}
	if lic.FeatureTier != TierEnterprise || lic.MaxNodes != 6 {
		t.Fatalf("unexpected parsed license: %+v", lic)
	}

	if err := verifierFor(t, otherPub).VerifyLicense(lic); err == nil {
		t.Fatal("license verified with the wrong public key")
	}

	forged := payload
	forged.FeatureTier = TierUltimate
	forgedJSON, _ := json.Marshal(forged)
	parts := strings.Split(key, ".")
	forgedKey := base64.StdEncoding.EncodeToString(forgedJSON) + "." + parts[1]
	forgedLic, err := v.ParseLicenseKey(forgedKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyLicense(forgedLic); err == nil {
		t.Fatal("tampered payload passed verification")
	}
}

func TestVerifier_InvalidEnvKeyFailsClosed(t *testing.T) {
	allowEnvTrustedKeys(t)
	t.Setenv("LICENSE_PUBLIC_KEY", "not-a-pem")
	priv, _ := testKeyPair(t)
	key, err := (&Verifier{}).GenerateLicense(enterprisePayload(time.Now().AddDate(1, 0, 0)), priv)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier()
	lic, err := v.ParseLicenseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyLicense(lic); err == nil {
		t.Fatal("expected verification to fail without a valid public key")
	}
}

func writeOfflineFile(t *testing.T, ov *OfflineValidator, key string, mutate func(*OfflineLicenseFile)) {
	t.Helper()
	lic, err := ov.verifier.ParseLicenseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	f := OfflineLicenseFile{
		Version:          "1.0",
		LicenseKey:       key,
		CustomerName:     lic.CustomerName,
		DeploymentScope:  string(lic.DeploymentScope),
		FeatureTier:      string(lic.FeatureTier),
		EnabledFeatures:  lic.EnabledFeatures,
		MaxTenants:       derefInt(lic.MaxTenants),
		MaxNodes:         lic.MaxNodes,
		MaxStorageGB:     int(derefInt64(lic.MaxStorageGB)),
		MaxArtifacts:     int(derefInt64(lic.MaxArtifacts)),
		MaxUsers:         derefInt(lic.MaxUsers),
		MaxRepositories:  derefInt(lic.MaxRepositories),
		IssuedAt:         lic.IssuedAt.Format(time.RFC3339),
		ExpiresAt:        lic.ExpiresAt.Format(time.RFC3339),
		Checksum:         ov.calculateChecksum(key),
		OfflineSupported: true,
	}
	if mutate != nil {
		mutate(&f)
	}
	data, _ := json.Marshal(f)
	if err := os.WriteFile(ov.licenseFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineLicense_RejectsUnsignedFieldTampering(t *testing.T) {
	priv, pub := testKeyPair(t)
	key, err := (&Verifier{}).GenerateLicense(enterprisePayload(time.Now().AddDate(0, 0, 10)), priv)
	if err != nil {
		t.Fatal(err)
	}

	ov := NewOfflineValidator(filepath.Join(t.TempDir(), "license.json"))
	ov.verifier = verifierFor(t, pub)

	writeOfflineFile(t, ov, key, nil)
	if _, err := ov.LoadLicenseFile(); err != nil {
		t.Fatalf("genuine offline file rejected: %v", err)
	}

	tampers := map[string]func(*OfflineLicenseFile){
		"tier":    func(f *OfflineLicenseFile) { f.FeatureTier = "ultimate" },
		"expiry":  func(f *OfflineLicenseFile) { f.ExpiresAt = time.Now().AddDate(50, 0, 0).Format(time.RFC3339) },
		"nodes":   func(f *OfflineLicenseFile) { f.MaxNodes = 1000 },
		"storage": func(f *OfflineLicenseFile) { f.MaxStorageGB = 999999 },
		"features": func(f *OfflineLicenseFile) {
			f.EnabledFeatures = append(f.EnabledFeatures, "admin_override")
		},
	}
	for name, mutate := range tampers {
		writeOfflineFile(t, ov, key, mutate)
		if _, err := ov.LoadLicenseFile(); err == nil {
			t.Fatalf("tampered %s was accepted", name)
		}
	}

	writeOfflineFile(t, ov, key, func(f *OfflineLicenseFile) {
		f.Features = append(f.Features, OfflineFeatureDetail{
			FeatureCode: "admin_override",
			FeatureName: "Forged",
			Enabled:     true,
		})
	})
	if enabled, err := ov.HasFeatureOffline("admin_override"); err != nil || enabled {
		t.Fatalf("unsigned feature catalog granted an entitlement: enabled=%v err=%v", enabled, err)
	}
}

func TestOfflineLicense_ExpiredBeyondGraceRejected(t *testing.T) {
	priv, pub := testKeyPair(t)
	payload := enterprisePayload(time.Now().Add(-8 * 24 * time.Hour))
	payload.IssuedAt = time.Now().Add(-15 * 24 * time.Hour).UTC().Format(time.RFC3339)
	graceDays := 7
	payload.GracePeriodDays = &graceDays
	key, err := (&Verifier{}).GenerateLicenseV2(payload, "test-2026", priv)
	if err != nil {
		t.Fatal(err)
	}
	ov := NewOfflineValidator(filepath.Join(t.TempDir(), "license.json"))
	ov.verifier = verifierForKeyID(t, "test-2026", pub)
	writeOfflineFile(t, ov, key, nil)
	if _, err := ov.LoadLicenseFile(); err == nil {
		t.Fatal("license expired beyond the grace period was accepted")
	}
}

func TestV2License_KeyRotationBindingAndRevocation(t *testing.T) {
	allowEnvTrustedKeys(t)
	t.Setenv("LICENSE_REVOCATION_FILE", "")
	t.Setenv("LICENSE_PUBLIC_KEY", "")
	privOld, pubOld := testKeyPair(t)
	privNew, pubNew := testKeyPair(t)
	payload := enterprisePayload(time.Now().AddDate(1, 0, 0))
	payload.InstallationID = "cluster-42"
	payload.EnabledFeatures = []string{"external_kms", "sso", "scim_provisioning", "ha_replication", "compliance_reports"}
	payload.DisabledFeatures = []string{"geo_replication"}
	key, err := (&Verifier{}).GenerateLicenseV2(payload, "2026-q4", privOld)
	if err != nil {
		t.Fatal(err)
	}
	v := &Verifier{}
	if err := v.SetPublicKeys(map[string]string{
		"2026-q3": pubOld,
		"2026-q4": pubOld,
		"2027-q1": pubNew,
	}); err != nil {
		t.Fatal(err)
	}
	keyringJSON, err := json.Marshal(map[string]string{"2026-q4": pubOld, "2027-q1": pubNew})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LICENSE_PUBLIC_KEYS", string(keyringJSON))
	configuredVerifier := NewVerifier()
	lic, err := v.ParseLicenseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LICENSE_INSTALLATION_ID", "cluster-42")
	if err := v.VerifyLicense(lic); err != nil {
		t.Fatalf("valid bound license rejected: %v", err)
	}
	configuredLicense, err := configuredVerifier.ParseLicenseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := configuredVerifier.VerifyLicense(configuredLicense); err != nil {
		t.Fatalf("configured keyring rejected license: %v", err)
	}

	t.Setenv("LICENSE_INSTALLATION_ID", "cluster-other")
	if err := v.VerifyLicense(lic); err == nil {
		t.Fatal("license bound to a different installation was accepted")
	}
	t.Setenv("LICENSE_INSTALLATION_ID", "cluster-42")

	newKey, err := (&Verifier{}).GenerateLicenseV2(payload, "2027-q1", privNew)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := v.ParseLicenseKey(newKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyLicense(rotated); err != nil {
		t.Fatalf("license signed with rotated key rejected: %v", err)
	}

	revocations, err := GenerateRevocationList(RevocationListPayload{
		Version:           1,
		Issuer:            "SecureStor Licensing CA (TEST)",
		IssuedAt:          time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:         time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		RevokedLicenseIDs: []string{lic.LicenseID.String()},
	}, "2026-q4", privOld)
	if err != nil {
		t.Fatal(err)
	}
	revocationPath := filepath.Join(t.TempDir(), "revocations.json")
	if err := os.WriteFile(revocationPath, revocations, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LICENSE_REVOCATION_FILE", revocationPath)
	if err := v.VerifyLicense(lic); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected signed revocation to block license, got %v", err)
	}

	var signed struct {
		Version   int    `json:"version"`
		KeyID     string `json:"kid"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(revocations, &signed); err != nil {
		t.Fatal(err)
	}
	replacement := byte('A')
	if signed.Payload[0] == replacement {
		replacement = 'B'
	}
	signed.Payload = string(replacement) + signed.Payload[1:]
	tampered, _ := json.Marshal(signed)
	if err := os.WriteFile(revocationPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyLicense(rotated); err == nil {
		t.Fatal("tampered revocation list was accepted")
	}
}
