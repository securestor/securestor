package license

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const maxLicenseTokenBytes = 64 * 1024

// Verifier handles license signature verification
type Verifier struct {
	legacyPublicKey *rsa.PublicKey
	publicKeys      map[string]*rsa.PublicKey
	configErr       error
	cacheMu         sync.Mutex
	verifyCache     map[[32]byte]time.Time
}

// NewVerifier creates a license verifier that trusts the signing keys
// compiled into the binary (see trustedkeys/README.md). Only development
// builds (-tags licensedev) also trust LICENSE_PUBLIC_KEY and
// LICENSE_PUBLIC_KEYS: in a production build whoever controls the
// environment could otherwise sign their own license.
func NewVerifier() *Verifier {
	v := &Verifier{
		publicKeys:  make(map[string]*rsa.PublicKey),
		verifyCache: make(map[[32]byte]time.Time),
	}
	var configErr error

	keys, err := embeddedTrustedKeys()
	if err != nil {
		configErr = fmt.Errorf("invalid compiled-in license keys: %w", err)
		keys = map[string]string{}
	}

	if envTrustedKeysAllowed {
		if envKeys := strings.TrimSpace(os.Getenv("LICENSE_PUBLIC_KEYS")); envKeys != "" {
			var extra map[string]string
			if err := json.Unmarshal([]byte(envKeys), &extra); err != nil {
				configErr = fmt.Errorf("invalid LICENSE_PUBLIC_KEYS JSON: %w", err)
			} else {
				for keyID, keyPEM := range extra {
					keys[keyID] = keyPEM
				}
			}
		}
	}

	if len(keys) > 0 {
		if err := v.SetPublicKeys(keys); err != nil {
			configErr = fmt.Errorf("invalid trusted license keys: %w", err)
		}
	}

	if envTrustedKeysAllowed {
		if envKey := strings.TrimSpace(os.Getenv("LICENSE_PUBLIC_KEY")); envKey != "" {
			if err := v.SetPublicKey(strings.ReplaceAll(envKey, "\\n", "\n")); err != nil {
				configErr = fmt.Errorf("invalid LICENSE_PUBLIC_KEY: %w", err)
			}
		}
	}

	// A trusted key named "default" also verifies legacy (v1) licenses.
	if v.legacyPublicKey == nil {
		v.legacyPublicKey = v.publicKeys["default"]
	}
	v.configErr = configErr
	return v
}

// ParseLicenseKey parses and decodes a license key
func (v *Verifier) ParseLicenseKey(licenseKey string) (*License, error) {
	if len(licenseKey) == 0 || len(licenseKey) > maxLicenseTokenBytes {
		return nil, fmt.Errorf("license key size is invalid")
	}
	parts := strings.Split(licenseKey, ".")
	if len(parts) != 2 && len(parts) != 3 {
		return nil, fmt.Errorf("invalid license key format")
	}

	var payloadB64, signatureB64, keyID, algorithm string
	switch len(parts) {
	case 2:
		payloadB64, signatureB64, algorithm = parts[0], parts[1], "RSA-SHA256"
	case 3:
		headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			return nil, fmt.Errorf("failed to decode license header: %w", err)
		}
		var header licenseHeader
		if err := json.Unmarshal(headerBytes, &header); err != nil {
			return nil, fmt.Errorf("failed to parse license header: %w", err)
		}
		if header.Version != 2 || header.Type != "SECURESTOR-LICENSE" || header.Algorithm != "PS256" || !validKeyID(header.KeyID) {
			return nil, fmt.Errorf("unsupported or invalid license header")
		}
		keyID, algorithm = header.KeyID, header.Algorithm
		payloadB64, signatureB64 = parts[1], parts[2]
	}

	payloadJSON, err := decodePayload(payloadB64, len(parts) == 3)
	if err != nil {
		return nil, err
	}
	var payload LicensePayload
	if err := decodeLicensePayload(payloadJSON, len(parts) == 3, &payload); err != nil {
		return nil, fmt.Errorf("failed to parse license payload: %w", err)
	}
	signature, err := decodeSignature(signatureB64, len(parts) == 3)
	if err != nil {
		return nil, err
	}

	license, err := licenseFromPayload(licenseKey, payload, len(parts) == 3)
	if err != nil {
		return nil, err
	}
	license.KeyID = keyID
	license.SignatureAlgorithm = algorithm
	license.LicenseSignature = base64.StdEncoding.EncodeToString(signature)
	return license, nil
}

type licenseHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
	Version   int    `json:"ver"`
}

func decodePayload(encoded string, rawURL bool) ([]byte, error) {
	var b []byte
	var err error
	if rawURL {
		b, err = base64.RawURLEncoding.DecodeString(encoded)
	} else {
		b, err = base64.StdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to decode license payload: %w", err)
	}
	return b, nil
}

func decodeSignature(encoded string, rawURL bool) ([]byte, error) {
	var b []byte
	var err error
	if rawURL {
		b, err = base64.RawURLEncoding.DecodeString(encoded)
	} else {
		b, err = base64.StdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to decode signature: %w", err)
	}
	return b, nil
}

func decodeLicensePayload(data []byte, strict bool, payload *LicensePayload) error {
	if !strict {
		return json.Unmarshal(data, payload)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(payload); err != nil {
		return err
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected trailing JSON value")
		}
		return err
	}
	return nil
}

func licenseFromPayload(licenseKey string, payload LicensePayload, strict bool) (*License, error) {
	// Parse timestamps
	issuedAt, err := time.Parse(time.RFC3339, payload.IssuedAt)
	if err != nil {
		return nil, fmt.Errorf("invalid issued_at timestamp: %w", err)
	}

	expiresAt, err := time.Parse(time.RFC3339, payload.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("invalid expires_at timestamp: %w", err)
	}
	if !expiresAt.After(issuedAt) {
		return nil, fmt.Errorf("expires_at must be after issued_at")
	}
	if strict {
		if err := ValidateLicensePayload(payload); err != nil {
			return nil, err
		}
		if payload.LicenseID == "" {
			return nil, fmt.Errorf("license_id is required for v2 licenses")
		}
	}

	// Create license
	license := &License{
		LicenseKey:       licenseKey,
		CustomerName:     payload.CustomerName,
		CustomerEmail:    payload.CustomerEmail,
		DeploymentScope:  payload.DeploymentScope,
		FeatureTier:      payload.FeatureTier,
		EnabledFeatures:  payload.EnabledFeatures,
		DisabledFeatures: payload.DisabledFeatures,
		MaxTenants:       payload.MaxTenants,
		MaxNodes:         payload.MaxNodes,
		MaxStorageGB:     payload.MaxStorageGB,
		MaxArtifacts:     payload.MaxArtifacts,
		MaxUsers:         payload.MaxUsers,
		MaxRepositories:  payload.MaxRepositories,
		IssuedAt:         issuedAt,
		ExpiresAt:        expiresAt,
		GracePeriodDays:  30,
		Status:           StatusInactive,
		Issuer:           payload.Issuer,
		LicenseType:      payload.LicenseType,
		Verified:         false,
		InstallationID:   payload.InstallationID,
	}
	if payload.GracePeriodDays != nil {
		license.GracePeriodDays = *payload.GracePeriodDays
	}
	if payload.NotBefore != "" {
		notBefore, err := time.Parse(time.RFC3339, payload.NotBefore)
		if err != nil {
			return nil, fmt.Errorf("invalid not_before timestamp: %w", err)
		}
		license.NotBefore = &notBefore
	}

	// Generate license ID from payload
	if payload.LicenseID != "" {
		if licenseID, err := uuid.Parse(payload.LicenseID); err == nil {
			license.LicenseID = licenseID
		} else {
			license.LicenseID = uuid.New()
		}
	} else {
		license.LicenseID = uuid.New()
	}

	return license, nil
}

// VerifyLicense verifies the cryptographic signature of a license
func (v *Verifier) VerifyLicense(license *License) error {
	if license == nil {
		return fmt.Errorf("license is required")
	}
	if license.LicenseKey == "COMMUNITY-LICENSE" {
		// Community license doesn't require verification
		return nil
	}
	if len(license.LicenseKey) == 0 || len(license.LicenseKey) > maxLicenseTokenBytes {
		return fmt.Errorf("license key size is invalid")
	}

	if v.configErr != nil {
		return v.configErr
	}
	cacheKey := sha256.Sum256([]byte(license.LicenseKey + "\x00" +
		license.LicenseID.String() + "\x00" +
		os.Getenv("LICENSE_INSTALLATION_ID") + "\x00" + os.Getenv("LICENSE_REVOCATION_FILE")))
	now := time.Now()
	v.cacheMu.Lock()
	if validUntil, ok := v.verifyCache[cacheKey]; ok && now.Before(validUntil) {
		v.cacheMu.Unlock()
		return nil
	}
	v.cacheMu.Unlock()

	parts := strings.Split(license.LicenseKey, ".")
	if len(parts) != 2 && len(parts) != 3 {
		return fmt.Errorf("invalid license key format")
	}

	var payloadB64, signatureB64 string
	var keyID string
	rawURL := len(parts) == 3
	if rawURL {
		headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			return fmt.Errorf("failed to decode license header: %w", err)
		}
		var header licenseHeader
		if err := json.Unmarshal(headerBytes, &header); err != nil {
			return fmt.Errorf("failed to parse license header: %w", err)
		}
		if header.Version != 2 || header.Type != "SECURESTOR-LICENSE" || header.Algorithm != "PS256" || !validKeyID(header.KeyID) {
			return fmt.Errorf("unsupported or invalid license header")
		}
		keyID, payloadB64, signatureB64 = header.KeyID, parts[1], parts[2]
	} else {
		payloadB64, signatureB64 = parts[0], parts[1]
	}
	signature, err := decodeSignature(signatureB64, rawURL)
	if err != nil {
		return err
	}

	publicKey := v.legacyPublicKey
	signingInput := payloadB64
	if rawURL {
		publicKey = v.publicKeys[keyID]
		signingInput = parts[0] + "." + payloadB64
	}
	if publicKey == nil {
		return fmt.Errorf("no trusted public key available for license key ID %q", keyID)
	}
	hash := sha256.Sum256([]byte(signingInput))
	if rawURL {
		err = rsa.VerifyPSS(publicKey, crypto.SHA256, hash[:], signature, &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       crypto.SHA256,
		})
	} else {
		err = rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, hash[:], signature)
	}
	if err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}

	payloadJSON, err := decodePayload(payloadB64, rawURL)
	if err != nil {
		return err
	}
	var payload LicensePayload
	if err := decodeLicensePayload(payloadJSON, rawURL, &payload); err != nil {
		return fmt.Errorf("failed to parse license payload: %w", err)
	}
	if rawURL {
		if err := ValidateLicensePayload(payload); err != nil {
			return err
		}
	}
	signedLicense, err := licenseFromPayload(license.LicenseKey, payload, rawURL)
	if err != nil {
		return err
	}
	signedLicense.KeyID = keyID
	if rawURL && license.KeyID != signedLicense.KeyID {
		return fmt.Errorf("license key ID does not match signed header")
	}
	if (payload.LicenseID != "" && license.LicenseID != signedLicense.LicenseID) ||
		license.CustomerName != signedLicense.CustomerName ||
		license.CustomerEmail != signedLicense.CustomerEmail ||
		license.DeploymentScope != signedLicense.DeploymentScope ||
		license.FeatureTier != signedLicense.FeatureTier ||
		!slices.Equal(license.EnabledFeatures, signedLicense.EnabledFeatures) ||
		!slices.Equal(license.DisabledFeatures, signedLicense.DisabledFeatures) ||
		!sameOptionalValue(license.MaxTenants, signedLicense.MaxTenants) ||
		license.MaxNodes != signedLicense.MaxNodes ||
		!sameOptionalValue(license.MaxStorageGB, signedLicense.MaxStorageGB) ||
		!sameOptionalValue(license.MaxArtifacts, signedLicense.MaxArtifacts) ||
		!sameOptionalValue(license.MaxUsers, signedLicense.MaxUsers) ||
		!sameOptionalValue(license.MaxRepositories, signedLicense.MaxRepositories) ||
		!license.IssuedAt.Equal(signedLicense.IssuedAt) ||
		!license.ExpiresAt.Equal(signedLicense.ExpiresAt) ||
		license.GracePeriodDays != signedLicense.GracePeriodDays {
		return fmt.Errorf("license claims do not match signed payload")
	}
	if signedLicense.NotBefore != nil && time.Now().Add(5*time.Minute).Before(*signedLicense.NotBefore) {
		return fmt.Errorf("license is not valid before %s", signedLicense.NotBefore.Format(time.RFC3339))
	}
	if signedLicense.InstallationID != "" {
		installationID := strings.TrimSpace(os.Getenv("LICENSE_INSTALLATION_ID"))
		if installationID == "" || installationID != signedLicense.InstallationID {
			return fmt.Errorf("license is bound to a different installation")
		}
	}
	revocationID := signedLicense.LicenseID
	if payload.LicenseID == "" {
		revocationID = license.LicenseID
	}
	if err := v.checkRevocation(revocationID); err != nil {
		return err
	}
	v.cacheMu.Lock()
	if len(v.verifyCache) >= 1024 {
		clear(v.verifyCache)
	}
	if v.verifyCache == nil {
		v.verifyCache = make(map[[32]byte]time.Time)
	}
	v.verifyCache[cacheKey] = now.Add(5 * time.Second)
	v.cacheMu.Unlock()

	return nil
}

// GenerateLicense generates a signed license (for license server use)
func (v *Verifier) GenerateLicense(payload LicensePayload, privateKeyPEM string) (string, error) {
	if err := ValidateLicensePayload(payload); err != nil {
		return "", err
	}
	privateKey, err := parseRSAPrivateKey(privateKeyPEM)
	if err != nil {
		return "", err
	}

	// Serialize payload
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("failed to marshal payload: %w", err)
	}

	// Encode payload as base64
	payloadBase64 := base64.StdEncoding.EncodeToString(payloadJSON)

	// Compute hash
	hash := sha256.Sum256([]byte(payloadBase64))

	// Sign
	signature, err := rsa.SignPKCS1v15(nil, privateKey, crypto.SHA256, hash[:])
	if err != nil {
		return "", fmt.Errorf("failed to sign license: %w", err)
	}

	// Encode signature as base64
	signatureBase64 := base64.StdEncoding.EncodeToString(signature)

	// Combine: PAYLOAD.SIGNATURE
	licenseKey := payloadBase64 + "." + signatureBase64

	return licenseKey, nil
}

// GenerateLicenseV2 signs a key-rotatable v2 license using RSA-PSS (PS256).
func (v *Verifier) GenerateLicenseV2(payload LicensePayload, keyID, privateKeyPEM string) (string, error) {
	privateKey, err := parseRSAPrivateKey(privateKeyPEM)
	if err != nil {
		return "", err
	}
	return v.GenerateLicenseV2WithSigner(payload, keyID, privateKey)
}

// GenerateLicenseV2WithSigner supports local keys and crypto.Signer-backed HSM/KMS keys.
func (v *Verifier) GenerateLicenseV2WithSigner(payload LicensePayload, keyID string, signer crypto.Signer) (string, error) {
	if signer == nil {
		return "", fmt.Errorf("signer is required")
	}
	if !validKeyID(keyID) {
		return "", fmt.Errorf("key ID is required")
	}
	publicKey, ok := signer.Public().(*rsa.PublicKey)
	if !ok || publicKey.N.BitLen() < 2048 {
		return "", fmt.Errorf("signer must use an RSA key of at least 2048 bits")
	}
	if payload.GracePeriodDays == nil {
		graceDays := 30
		payload.GracePeriodDays = &graceDays
	}
	if err := ValidateLicensePayload(payload); err != nil {
		return "", err
	}
	if payload.LicenseID == "" {
		return "", fmt.Errorf("license_id is required for v2 licenses")
	}
	headerJSON, err := json.Marshal(licenseHeader{
		Algorithm: "PS256",
		KeyID:     keyID,
		Type:      "SECURESTOR-LICENSE",
		Version:   2,
	})
	if err != nil {
		return "", fmt.Errorf("failed to marshal license header: %w", err)
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("failed to marshal license payload: %w", err)
	}
	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := headerB64 + "." + payloadB64
	hash := sha256.Sum256([]byte(signingInput))
	signature, err := signer.Sign(rand.Reader, hash[:], &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthEqualsHash,
		Hash:       crypto.SHA256,
	})
	if err != nil {
		return "", fmt.Errorf("failed to sign license: %w", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// GenerateRevocationList returns a signed revocation-list JSON document.
func GenerateRevocationList(payload RevocationListPayload, keyID, privateKeyPEM string) ([]byte, error) {
	privateKey, err := parseRSAPrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	if !validKeyID(keyID) || payload.Version != 1 || strings.TrimSpace(payload.Issuer) == "" {
		return nil, fmt.Errorf("revocation list requires version 1, an issuer and a key ID")
	}
	issuedAt, err := time.Parse(time.RFC3339, payload.IssuedAt)
	if err != nil {
		return nil, fmt.Errorf("invalid revocation list issued_at: %w", err)
	}
	expiresAt, err := time.Parse(time.RFC3339, payload.ExpiresAt)
	if err != nil || !expiresAt.After(issuedAt) || expiresAt.After(issuedAt.Add(90*24*time.Hour)) {
		return nil, fmt.Errorf("revocation list expiry must be within 90 days of issue")
	}
	if issuedAt.After(time.Now().Add(5*time.Minute)) || !expiresAt.After(time.Now()) {
		return nil, fmt.Errorf("revocation list must be issued and valid now")
	}
	seen := make(map[uuid.UUID]struct{}, len(payload.RevokedLicenseIDs))
	for _, id := range payload.RevokedLicenseIDs {
		parsed, err := uuid.Parse(id)
		if err != nil {
			return nil, fmt.Errorf("invalid revoked license ID %q", id)
		}
		if _, exists := seen[parsed]; exists {
			return nil, fmt.Errorf("duplicate revoked license ID %q", id)
		}
		seen[parsed] = struct{}{}
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal revocation list: %w", err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	hash := sha256.Sum256([]byte(keyID + "." + payloadB64))
	signature, err := rsa.SignPSS(rand.Reader, privateKey, crypto.SHA256, hash[:], &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthEqualsHash,
		Hash:       crypto.SHA256,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to sign revocation list: %w", err)
	}
	signed := struct {
		Version   int    `json:"version"`
		KeyID     string `json:"kid"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{
		Version:   1,
		KeyID:     keyID,
		Payload:   payloadB64,
		Signature: base64.RawURLEncoding.EncodeToString(signature),
	}
	data, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal signed revocation list: %w", err)
	}
	return data, nil
}

func parseRSAPrivateKey(privateKeyPEM string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(privateKeyPEM))
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block")
	}
	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		pkcs8Key, pkcs8Err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if pkcs8Err != nil {
			return nil, fmt.Errorf("failed to parse private key: %w", err)
		}
		rsaKey, ok := pkcs8Key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("private key is not RSA")
		}
		privateKey = rsaKey
	}
	if err := privateKey.Validate(); err != nil {
		return nil, fmt.Errorf("invalid RSA private key: %w", err)
	}
	if privateKey.N.BitLen() < 2048 || privateKey.N.BitLen() > 8192 {
		return nil, fmt.Errorf("RSA private key must be between 2048 and 8192 bits")
	}
	return privateKey, nil
}

// SetPublicKey sets a custom public key for verification
func (v *Verifier) SetPublicKey(publicKeyPEM string) error {
	publicKey, err := parseRSAPublicKey(publicKeyPEM)
	if err != nil {
		return err
	}
	if v.publicKeys == nil {
		v.publicKeys = make(map[string]*rsa.PublicKey)
	}
	v.legacyPublicKey = publicKey
	v.publicKeys["default"] = publicKey
	v.configErr = nil
	v.clearVerificationCache()
	return nil
}

// SetPublicKeys configures trusted v2 public keys by key ID.
func (v *Verifier) SetPublicKeys(keys map[string]string) error {
	if len(keys) == 0 {
		return fmt.Errorf("at least one public key is required")
	}
	if len(keys) > 32 {
		return fmt.Errorf("no more than 32 trusted public keys may be configured")
	}
	parsed := make(map[string]*rsa.PublicKey, len(keys))
	for keyID, keyPEM := range keys {
		if !validKeyID(keyID) {
			return fmt.Errorf("public key ID is invalid")
		}
		key, err := parseRSAPublicKey(strings.ReplaceAll(keyPEM, "\\n", "\n"))
		if err != nil {
			return fmt.Errorf("invalid public key %q: %w", keyID, err)
		}
		parsed[keyID] = key
	}
	if v.legacyPublicKey != nil {
		if _, configured := parsed["default"]; !configured {
			parsed["default"] = v.legacyPublicKey
		}
	}
	v.publicKeys = parsed
	v.configErr = nil
	v.clearVerificationCache()
	return nil
}

func (v *Verifier) clearVerificationCache() {
	v.cacheMu.Lock()
	if v.verifyCache == nil {
		v.verifyCache = make(map[[32]byte]time.Time)
	}
	clear(v.verifyCache)
	v.cacheMu.Unlock()
}

func parseRSAPublicKey(publicKeyPEM string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block")
	}

	publicKey, err := x509.ParsePKCS1PublicKey(block.Bytes)
	if err != nil {
		pubKeyInterface, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse public key: %w", err)
		}

		var ok bool
		publicKey, ok = pubKeyInterface.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("not an RSA public key")
		}
	}
	if publicKey.N.BitLen() < 2048 || publicKey.N.BitLen() > 8192 {
		return nil, fmt.Errorf("RSA public key must be between 2048 and 8192 bits")
	}
	return publicKey, nil
}

// ValidateLicensePayload validates the license payload for business logic
func ValidateLicensePayload(payload LicensePayload) error {
	if strings.TrimSpace(payload.CustomerName) == "" {
		return fmt.Errorf("customer_name is required")
	}
	if len(payload.CustomerName) > 255 || len(payload.Issuer) > 255 || len(payload.CustomerEmail) > 254 {
		return fmt.Errorf("customer_name, issuer, or customer_email exceeds maximum length")
	}
	if payload.Issuer == "" {
		return fmt.Errorf("issuer is required")
	}
	if payload.CustomerEmail != "" {
		address, err := mail.ParseAddress(payload.CustomerEmail)
		if err != nil || address.Address != payload.CustomerEmail {
			return fmt.Errorf("customer_email is invalid")
		}
	}
	switch payload.DeploymentScope {
	case DeploymentSelfHosted, DeploymentSaaS, DeploymentAirGapped, DeploymentHybrid:
	default:
		return fmt.Errorf("invalid deployment_scope %q", payload.DeploymentScope)
	}
	switch payload.FeatureTier {
	case TierCommunity, TierProfessional, TierEnterprise, TierUltimate:
	default:
		return fmt.Errorf("invalid feature_tier %q", payload.FeatureTier)
	}
	switch payload.LicenseType {
	case LicenseTrial, LicenseCommercial, LicenseNFR, LicenseEducational, LicenseOpenSource:
	default:
		return fmt.Errorf("invalid license_type %q", payload.LicenseType)
	}
	if payload.LicenseID != "" {
		if _, err := uuid.Parse(payload.LicenseID); err != nil {
			return fmt.Errorf("invalid license_id: %w", err)
		}
	}

	issuedAt, err := time.Parse(time.RFC3339, payload.IssuedAt)
	if err != nil {
		return fmt.Errorf("invalid issued_at: %w", err)
	}

	expiresAt, err := time.Parse(time.RFC3339, payload.ExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid expires_at: %w", err)
	}

	if !expiresAt.After(issuedAt) {
		return fmt.Errorf("expires_at must be after issued_at")
	}
	if issuedAt.After(time.Now().Add(5 * time.Minute)) {
		return fmt.Errorf("issued_at cannot be more than 5 minutes in the future")
	}
	if payload.NotBefore != "" {
		notBefore, err := time.Parse(time.RFC3339, payload.NotBefore)
		if err != nil {
			return fmt.Errorf("invalid not_before: %w", err)
		}
		if notBefore.Before(issuedAt) || !notBefore.Before(expiresAt) {
			return fmt.Errorf("not_before must be between issued_at and expires_at")
		}
	}
	if payload.GracePeriodDays != nil && (*payload.GracePeriodDays < 0 || *payload.GracePeriodDays > 90) {
		return fmt.Errorf("grace_period_days must be between 0 and 90")
	}
	if payload.InstallationID != "" && len(payload.InstallationID) > 255 {
		return fmt.Errorf("installation_id exceeds 255 characters")
	}
	if len(payload.EnabledFeatures) > 1000 || len(payload.DisabledFeatures) > 1000 {
		return fmt.Errorf("feature entitlement list exceeds 1000 entries")
	}
	seenFeatures := make(map[string]struct{}, len(payload.EnabledFeatures))
	for _, feature := range payload.EnabledFeatures {
		feature = strings.TrimSpace(feature)
		if !validFeatureCode(feature) {
			return fmt.Errorf("enabled_features contains an invalid feature code")
		}
		if _, exists := seenFeatures[feature]; exists {
			return fmt.Errorf("enabled_features contains duplicate %q", feature)
		}
		seenFeatures[feature] = struct{}{}
	}
	seenDisabled := make(map[string]struct{}, len(payload.DisabledFeatures))
	for _, feature := range payload.DisabledFeatures {
		feature = strings.TrimSpace(feature)
		if !validFeatureCode(feature) {
			return fmt.Errorf("disabled_features contains an invalid feature code")
		}
		if _, exists := seenDisabled[feature]; exists {
			return fmt.Errorf("disabled_features contains duplicate %q", feature)
		}
		if _, exists := seenFeatures[feature]; exists {
			return fmt.Errorf("feature %q cannot be both enabled and disabled", feature)
		}
		seenDisabled[feature] = struct{}{}
	}

	if payload.MaxNodes < 1 {
		return fmt.Errorf("max_nodes must be at least 1")
	}

	if payload.MaxTenants != nil && *payload.MaxTenants < 1 {
		return fmt.Errorf("max_tenants must be at least 1 if specified")
	}

	if payload.MaxStorageGB != nil && *payload.MaxStorageGB < 1 {
		return fmt.Errorf("max_storage_gb must be at least 1 if specified")
	}

	if payload.MaxArtifacts != nil && *payload.MaxArtifacts < 1 {
		return fmt.Errorf("max_artifacts must be at least 1 if specified")
	}
	if payload.MaxUsers != nil && *payload.MaxUsers < 1 {
		return fmt.Errorf("max_users must be at least 1 if specified")
	}
	if payload.MaxRepositories != nil && *payload.MaxRepositories < 1 {
		return fmt.Errorf("max_repositories must be at least 1 if specified")
	}

	return nil
}

type RevocationListPayload struct {
	Version           int      `json:"version"`
	Issuer            string   `json:"issuer"`
	IssuedAt          string   `json:"issued_at"`
	ExpiresAt         string   `json:"expires_at"`
	RevokedLicenseIDs []string `json:"revoked_license_ids"`
}

func (v *Verifier) checkRevocation(licenseID uuid.UUID) error {
	path := strings.TrimSpace(os.Getenv("LICENSE_REVOCATION_FILE"))
	if path == "" {
		return nil
	}
	info, err := os.Stat(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("revocation list unavailable: %w", err)
	}
	if info.Size() > 1<<20 {
		return fmt.Errorf("revocation list exceeds maximum size")
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("revocation list unavailable: %w", err)
	}
	if len(data) > 1<<20 {
		return fmt.Errorf("revocation list exceeds maximum size")
	}
	var signed struct {
		Version   int    `json:"version"`
		KeyID     string `json:"kid"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(data, &signed); err != nil {
		return fmt.Errorf("invalid revocation list: %w", err)
	}
	if signed.Version != 1 || !validKeyID(signed.KeyID) {
		return fmt.Errorf("unsupported revocation list version %d", signed.Version)
	}

	key := v.publicKeys[signed.KeyID]
	if key == nil {
		return fmt.Errorf("revocation list uses untrusted key ID %q", signed.KeyID)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(signed.Payload)
	if err != nil {
		return fmt.Errorf("invalid revocation list payload: %w", err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	if err != nil {
		return fmt.Errorf("invalid revocation list signature: %w", err)
	}
	hash := sha256.Sum256([]byte(signed.KeyID + "." + signed.Payload))
	if err := rsa.VerifyPSS(key, crypto.SHA256, hash[:], signature, &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthEqualsHash,
		Hash:       crypto.SHA256,
	}); err != nil {
		return fmt.Errorf("revocation list signature verification failed: %w", err)
	}
	var list RevocationListPayload
	if err := json.Unmarshal(payloadBytes, &list); err != nil {
		return fmt.Errorf("invalid revocation list payload: %w", err)
	}
	issuedAt, err := time.Parse(time.RFC3339, list.IssuedAt)
	if err != nil {
		return fmt.Errorf("invalid revocation list issued_at: %w", err)
	}
	expiresAt, err := time.Parse(time.RFC3339, list.ExpiresAt)
	if err != nil || list.Version != 1 || list.Issuer == "" || !expiresAt.After(issuedAt) ||
		expiresAt.After(issuedAt.Add(90*24*time.Hour)) || !expiresAt.After(time.Now()) ||
		issuedAt.After(time.Now().Add(5*time.Minute)) {
		return fmt.Errorf("revocation list is invalid or expired")
	}
	for _, revokedID := range list.RevokedLicenseIDs {
		parsedID, err := uuid.Parse(revokedID)
		if err != nil {
			return fmt.Errorf("revocation list contains invalid license ID")
		}
		if parsedID == licenseID {
			return fmt.Errorf("license %s has been revoked", licenseID)
		}
	}
	return nil
}

func validKeyID(keyID string) bool {
	if len(keyID) == 0 || len(keyID) > 128 {
		return false
	}
	for _, char := range keyID {
		if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' || char == '.') {
			return false
		}
	}
	return true
}

func validFeatureCode(code string) bool {
	if len(code) == 0 || len(code) > 100 {
		return false
	}

	for _, char := range code {
		if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' || char == '.') {
			return false
		}
	}
	return true
}

func sameOptionalValue[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
