package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/models"
)

// Sensitive property values are encrypted with envelope encryption: each
// value has its own AES-256-GCM data key, wrapped by the server's KMS (the
// one that protects artifacts), so values survive restarts and every replica
// reads them. A value is bound to its tenant and property.

// envelopeAlgorithm marks values in this format. Values marked
// "AES-256-GCM" are from releases that kept the key in memory only; they
// cannot be read once that process has ended.
const envelopeAlgorithm = "AES-256-GCM-ENVELOPE"

const maskedValue = "***MASKED***"

// ErrPropertyUnreadable means a sensitive value's key no longer exists.
var ErrPropertyUnreadable = errors.New("this value was encrypted with a key that no longer exists; set the value again")

type sealedValue struct {
	Key  []byte `json:"k"` // data key, wrapped by the KMS
	Data []byte `json:"d"`
}

func propertyBinding(p *models.ArtifactProperty) string {
	return "property:" + p.TenantID.String() + ":" + p.ID.String()
}

// seal encrypts value into the property and clears the plain value.
func (s *PropertyService) seal(p *models.ArtifactProperty, value string) error {
	if s.encryption == nil {
		return errors.New("no encryption service for sensitive properties")
	}
	if p.ID == uuid.Nil {
		p.ID = uuid.New()
	}
	enc, err := s.encryption.EncryptArtifact(propertyBinding(p), []byte(value), s.kmsKeyID)
	if err != nil {
		return fmt.Errorf("encrypt sensitive value: %w", err)
	}
	raw, err := json.Marshal(sealedValue{Key: enc.EncryptedDEK, Data: enc.Ciphertext})
	if err != nil {
		return err
	}
	sealed, nonce := base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(enc.Nonce)
	keyID, algorithm := s.kmsKeyID, envelopeAlgorithm
	p.EncryptedValue, p.Nonce, p.EncryptionKeyID, p.EncryptionAlgorithm = &sealed, &nonce, &keyID, &algorithm
	p.Value = ""
	return nil
}

// open returns a sensitive property's plain value.
func (s *PropertyService) open(p *models.ArtifactProperty) (string, error) {
	if p.EncryptedValue == nil || p.Nonce == nil {
		return p.Value, nil // stored before it was marked sensitive; see SealPlaintext
	}
	if p.EncryptionAlgorithm == nil || *p.EncryptionAlgorithm != envelopeAlgorithm {
		return "", ErrPropertyUnreadable
	}
	if s.encryption == nil {
		return "", errors.New("no encryption service for sensitive properties")
	}
	raw, err := base64.StdEncoding.DecodeString(*p.EncryptedValue)
	if err != nil {
		return "", fmt.Errorf("decode sensitive value: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(*p.Nonce)
	if err != nil {
		return "", fmt.Errorf("decode nonce: %w", err)
	}
	var v sealedValue
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", fmt.Errorf("decode sensitive value: %w", err)
	}
	keyID := s.kmsKeyID
	if p.EncryptionKeyID != nil {
		keyID = *p.EncryptionKeyID
	}
	plain, err := s.encryption.DecryptArtifact(&encrypt.EncryptedData{
		Ciphertext: v.Data, EncryptedDEK: v.Key, Nonce: nonce, TenantID: propertyBinding(p),
	}, keyID)
	if err != nil {
		return "", fmt.Errorf("decrypt sensitive value: %w", err)
	}
	return string(plain), nil
}

// clearSealed turns the property back into one with a plain value.
func clearSealed(p *models.ArtifactProperty, value string) {
	p.Value = value
	p.EncryptedValue, p.Nonce, p.EncryptionKeyID, p.EncryptionAlgorithm = nil, nil, nil, nil
}

// SealPlaintext encrypts sensitive values still stored in plain text: earlier
// releases left them so when an existing property was marked sensitive. It
// runs at server start and does nothing once none are left.
func (s *PropertyService) SealPlaintext(ctx context.Context) (int, error) {
	found, err := s.repo.PlaintextSensitive(database.WithSystemScope(ctx))
	if err != nil {
		return 0, err
	}
	sealed := 0
	for _, p := range found {
		if err := s.seal(p, p.Value); err != nil {
			return sealed, err
		}
		if err := s.repo.Update(database.WithTenantScope(ctx, p.TenantID), p); err != nil {
			// Another replica or an edit got there first
			slog.WarnContext(ctx, "sensitive property not sealed", "component", "properties", "property_id", p.ID, "error", err)
			continue
		}
		sealed++
	}
	return sealed, nil
}
