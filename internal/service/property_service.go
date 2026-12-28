package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
)

// PropertyService handles business logic for artifact properties
type PropertyService struct {
	repo       *repository.PropertyRepository
	encryption *encrypt.EncryptionService // protects sensitive values (property_seal.go)
	kmsKeyID   string
}

// NewPropertyService creates a new property service. Sensitive values are
// encrypted with keys wrapped by encryption's KMS under kmsKeyID.
func NewPropertyService(repo *repository.PropertyRepository, encryption *encrypt.EncryptionService, kmsKeyID string) *PropertyService {
	return &PropertyService{repo: repo, encryption: encryption, kmsKeyID: kmsKeyID}
}

var (
	// Property key must be alphanumeric with dots, dashes, underscores
	propertyKeyRegex = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,255}$`)

	// System property prefixes (read-only, managed by system)
	systemPropertyPrefixes = []string{
		"securestor.",
		"artifact.",
		"scanner.",
		"compliance.",
		"signature.",
	}

	// Single keys that are the system's; others with their prefix are free
	systemPropertyKeys = map[string]bool{
		models.PropertyScanStatus:                true,
		models.PropertyScanDate:                  true,
		models.PropertyScanVulnerabilities:       true,
		models.PropertySBOMID:                    true,
		models.PropertySecuritySignatureVerified: true,
		models.PropertySecurityRiskScore:         true,
	}
)

// Validation constants
const (
	MaxValueSize       = 64 * 1024 // 64KB max value size
	MaxDescriptionSize = 1024      // 1KB max description
	MaxTagsCount       = 20        // Maximum 20 tags per property
	MaxTagSize         = 100       // characters in one tag
)

// What can be wrong with a request about a property. A *PropertyError wraps
// one of them and says what in words for the caller.
var (
	ErrPropertyInvalid  = errors.New("invalid property")
	ErrPropertyReserved = errors.New("system property")
	ErrPropertyExists   = repository.ErrPropertyExists
	ErrPropertyConflict = repository.ErrPropertyConflict
	ErrPropertyNotFound = repository.ErrPropertyNotFound
	ErrArtifactNotFound = repository.ErrPropertyArtifact
)

// PropertyError is a refused request, with a message fit for the caller.
type PropertyError struct {
	Kind    error
	Message string
}

func (e *PropertyError) Error() string { return e.Message }
func (e *PropertyError) Unwrap() error { return e.Kind }

func invalidProperty(format string, args ...interface{}) error {
	return &PropertyError{Kind: ErrPropertyInvalid, Message: fmt.Sprintf(format, args...)}
}

// ValidatePropertyKey validates property key format
func ValidatePropertyKey(key string) error {
	switch {
	case key == "":
		return invalidProperty("Give the property a key")
	case len(key) > 255:
		return invalidProperty("The key is too long (at most 255 characters)")
	case !propertyKeyRegex.MatchString(key):
		return invalidProperty("The key can only contain letters, numbers, dots, dashes and underscores")
	case systemPropertyKeys[strings.ToLower(key)]:
		return invalidProperty("The key %s is reserved for the system", key)
	case IsSystemProperty(key):
		return invalidProperty("Keys starting with %s are reserved for the system", strings.Join(systemPropertyPrefixes, ", "))
	}
	return nil
}

// IsSystemProperty checks if a key is a system property, in any case:
// "Scanner.x" would pass for "scanner.x".
func IsSystemProperty(key string) bool {
	key = strings.ToLower(key)
	if systemPropertyKeys[key] {
		return true
	}
	for _, prefix := range systemPropertyPrefixes {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// ValidatePropertyValue validates a value's size and that it is of its type.
func ValidatePropertyValue(value, valueType string) error {
	switch {
	case value == "":
		return invalidProperty("Give the property a value")
	case len(value) > MaxValueSize:
		return invalidProperty("The value is too large (at most %d bytes)", MaxValueSize)
	case strings.ContainsRune(value, 0):
		return invalidProperty("The value contains a null byte, which cannot be stored")
	}
	switch valueType {
	case "string":
	case "number":
		var n json.Number
		if json.Unmarshal([]byte(value), &n) != nil || strings.HasPrefix(strings.TrimSpace(value), `"`) || n == "" {
			return invalidProperty("The value is not a number")
		}
	case "boolean":
		if value != "true" && value != "false" {
			return invalidProperty("A boolean value is true or false")
		}
	case "json":
		if !json.Valid([]byte(value)) {
			return invalidProperty("The value is not valid JSON")
		}
	case "array":
		var items []json.RawMessage
		if json.Unmarshal([]byte(value), &items) != nil || items == nil {
			return invalidProperty(`The value is not a JSON array, for example ["a", "b"]`)
		}
	default:
		return invalidProperty("The type must be string, number, boolean, json or array")
	}
	return nil
}

// ValidateDescription validates description size
func ValidateDescription(description string) error {
	if utf8.RuneCountInString(description) > MaxDescriptionSize {
		return invalidProperty("The description is too long (at most %d characters)", MaxDescriptionSize)
	}
	if strings.ContainsRune(description, 0) {
		return invalidProperty("The description contains a null byte, which cannot be stored")
	}
	return nil
}

// ValidateTags validates the number of tags and their length
func ValidateTags(tags []string) error {
	if len(tags) > MaxTagsCount {
		return invalidProperty("Too many tags (at most %d)", MaxTagsCount)
	}
	for _, t := range tags {
		if strings.TrimSpace(t) == "" || utf8.RuneCountInString(t) > MaxTagSize || strings.ContainsRune(t, 0) {
			return invalidProperty("A tag is 1 to %d characters", MaxTagSize)
		}
	}
	return nil
}

// CreateProperty adds a property to an artifact of the tenant.
func (s *PropertyService) CreateProperty(ctx context.Context, tenantID, artifactID uuid.UUID, req *models.CreatePropertyRequest, userID uuid.UUID) (*models.PropertyResponse, error) {
	valueType := req.ValueType
	if valueType == "" {
		valueType = "string"
	}
	for _, err := range []error{
		ValidatePropertyKey(req.Key), ValidatePropertyValue(req.Value, valueType),
		ValidateDescription(req.Description), ValidateTags(req.Tags),
	} {
		if err != nil {
			return nil, err
		}
	}

	property := &models.ArtifactProperty{
		TenantID:     tenantID,
		ArtifactID:   artifactID.String(),
		Key:          req.Key,
		Value:        req.Value,
		ValueType:    valueType,
		IsSensitive:  req.IsSensitive,
		IsMultiValue: req.IsMultiValue,
		Tags:         req.Tags,
		CreatedBy:    &userID,
		UpdatedBy:    &userID,
	}
	if req.Description != "" {
		property.Description = &req.Description
	}
	if req.IsSensitive {
		if err := s.seal(property, req.Value); err != nil {
			slog.ErrorContext(ctx, "sensitive property not encrypted", "error", err)
			return nil, err
		}
	}
	if err := s.repo.Create(ctx, property); err != nil {
		if errors.Is(err, ErrPropertyExists) {
			return nil, &PropertyError{ErrPropertyExists, "The artifact already has a property with this key. Edit it, or mark the new one as multi-value."}
		}
		return nil, err
	}
	slog.InfoContext(ctx, "property created", "tenant_id", tenantID, "artifact_id", artifactID, "key", req.Key, "sensitive", req.IsSensitive)
	return s.toPropertyResponse(property, true), nil
}

// GetProperty retrieves a property. A sensitive value is masked unless
// reveal is set; the caller checks who may see it.
func (s *PropertyService) GetProperty(ctx context.Context, tenantID, propertyID uuid.UUID, reveal bool) (*models.PropertyResponse, error) {
	property, err := s.repo.Get(ctx, tenantID, propertyID)
	if err != nil {
		return nil, err
	}
	response := s.toPropertyResponse(property, !reveal)
	if reveal && property.IsSensitive {
		if response.Value, err = s.open(property); err != nil {
			return nil, err
		}
	}
	return response, nil
}

// GetPropertiesByArtifact retrieves an artifact's properties;
// ErrArtifactNotFound when the tenant has no such artifact.
func (s *PropertyService) GetPropertiesByArtifact(ctx context.Context, tenantID uuid.UUID, artifactID uuid.UUID, limit, offset int, maskSensitive bool) ([]*models.PropertyResponse, int, error) {
	properties, total, err := s.repo.GetByArtifact(ctx, tenantID, artifactID, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to get properties: %w", err)
	}

	responses := make([]*models.PropertyResponse, len(properties))
	for i, property := range properties {
		response := s.toPropertyResponse(property, maskSensitive)
		if !maskSensitive && property.IsSensitive {
			value, err := s.open(property)
			if err != nil {
				slog.ErrorContext(ctx, "sensitive property not readable", "property_id", property.ID, "error", err)
				value, response.Masked = maskedValue, true
			}
			response.Value = value
		}

		responses[i] = response
	}

	return responses, total, nil
}

// UpdateProperty changes a property. Fields the request leaves out stay.
func (s *PropertyService) UpdateProperty(ctx context.Context, tenantID, propertyID uuid.UUID, req *models.UpdatePropertyRequest, userID uuid.UUID) (*models.PropertyResponse, error) {
	property, err := s.repo.Get(ctx, tenantID, propertyID)
	if err != nil {
		return nil, err
	}
	if property.IsSystem {
		return nil, &PropertyError{ErrPropertyReserved, "This property is managed by the system and cannot be changed"}
	}
	conflict := &PropertyError{ErrPropertyConflict, "Someone else just changed this property. Reload it and try again."}
	if req.Version != nil && *req.Version != property.Version {
		return nil, conflict
	}
	if req.Description != nil {
		if err := ValidateDescription(*req.Description); err != nil {
			return nil, err
		}
		property.Description = req.Description
	}
	if req.Tags != nil {
		if err := ValidateTags(req.Tags); err != nil {
			return nil, err
		}
		property.Tags = req.Tags
	}

	// The value must be of the type the property ends up with. A value and
	// type that both stay are left alone: older ones were not checked.
	typeChanged := req.ValueType != nil && *req.ValueType != property.ValueType
	if req.ValueType != nil {
		property.ValueType = *req.ValueType
	}
	if req.Value != nil || typeChanged {
		value := property.Value
		if req.Value != nil {
			value = *req.Value
		} else if property.IsSensitive {
			if value, err = s.open(property); err != nil {
				return nil, err
			}
		}
		if err := ValidatePropertyValue(value, property.ValueType); err != nil {
			return nil, err
		}
	}

	property.UpdatedBy = &userID

	// A sensitive value is stored encrypted only, a plain one in plain text
	// only, also when the property changes from one to the other.
	wasSensitive := property.IsSensitive
	if req.IsSensitive != nil {
		property.IsSensitive = *req.IsSensitive
	}
	if req.Value != nil || property.IsSensitive != wasSensitive {
		value := property.Value
		switch {
		case req.Value != nil:
			value = *req.Value
		case wasSensitive:
			if value, err = s.open(property); err != nil {
				return nil, err
			}
		}
		if property.IsSensitive {
			err = s.seal(property, value)
		} else {
			clearSealed(property, value)
		}
		if err != nil {
			slog.ErrorContext(ctx, "sensitive property not encrypted", "property_id", property.ID, "error", err)
			return nil, err
		}
	}

	// Update in database
	if err := s.repo.Update(ctx, property); err != nil {
		if errors.Is(err, ErrPropertyConflict) {
			return nil, conflict
		}
		return nil, err
	}

	slog.Info(fmt.Sprintf("Property updated: tenant=%s property_id=%s key=%s", tenantID, propertyID, property.Key))

	return s.toPropertyResponse(property, true), nil
}

// DeleteProperty deletes a property
func (s *PropertyService) DeleteProperty(ctx context.Context, tenantID, propertyID, userID uuid.UUID) error {
	property, err := s.repo.Get(ctx, tenantID, propertyID)
	if err != nil {
		return err
	}
	if property.IsSystem {
		return &PropertyError{ErrPropertyReserved, "This property is managed by the system and cannot be deleted"}
	}
	if err := s.repo.Delete(ctx, tenantID, propertyID); err != nil {
		return err
	}

	slog.Info(fmt.Sprintf("Property deleted: tenant=%s property_id=%s key=%s", tenantID, propertyID, property.Key))

	return nil
}

// SearchProperties searches the tenant's properties, leaving out those in the
// hidden repositories. Sensitive values are always masked.
func (s *PropertyService) SearchProperties(ctx context.Context, tenantID uuid.UUID, req *models.SearchPropertiesRequest, hidden []string) ([]*models.PropertySearchResult, int, error) {
	results, total, err := s.repo.Search(ctx, tenantID, req, hidden)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to search properties: %w", err)
	}

	// Mask sensitive values
	for _, result := range results {
		if result.IsSensitive {
			result.Value = maskedValue
		}
	}

	return results, total, nil
}

// GetStatistics returns property statistics for a tenant, leaving out the
// hidden repositories.
func (s *PropertyService) GetStatistics(ctx context.Context, tenantID uuid.UUID, hidden []string) (*models.PropertyStatistics, error) {
	stats, err := s.repo.GetStatistics(ctx, tenantID, hidden)
	if err != nil {
		return nil, fmt.Errorf("failed to get statistics: %w", err)
	}
	return stats, nil
}

// toPropertyResponse converts ArtifactProperty to PropertyResponse
func (s *PropertyService) toPropertyResponse(property *models.ArtifactProperty, maskSensitive bool) *models.PropertyResponse {
	response := &models.PropertyResponse{
		ID:           property.ID,
		TenantID:     property.TenantID,
		RepositoryID: property.RepositoryID,
		ArtifactID:   property.ArtifactID,
		Key:          property.Key,
		Value:        property.Value,
		ValueType:    property.ValueType,
		IsSensitive:  property.IsSensitive,
		IsSystem:     property.IsSystem,
		IsMultiValue: property.IsMultiValue,
		Description:  property.Description,
		Tags:         property.Tags,
		CreatedBy:    property.CreatedBy,
		CreatedAt:    property.CreatedAt,
		UpdatedBy:    property.UpdatedBy,
		UpdatedAt:    property.UpdatedAt,
		Version:      property.Version,
		Masked:       false,
	}

	// Mask sensitive values if requested
	if maskSensitive && property.IsSensitive {
		response.Value = maskedValue
		response.Masked = true
	}

	return response
}
