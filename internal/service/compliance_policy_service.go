package service

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/models"
)

// CompliancePolicyService reads an organization's compliance policies. Changing
// them is a paid feature (ee/internal/policies); reading never is.
type CompliancePolicyService struct {
	db *sql.DB
}

// NewCompliancePolicyService creates a new compliance policy service
func NewCompliancePolicyService(db *sql.DB) *CompliancePolicyService {
	return &CompliancePolicyService{db: db}
}

// CompliancePolicyColumns are the columns ScanCompliancePolicy reads.
const CompliancePolicyColumns = `policy_id, tenant_id, name, type, COALESCE(status, 'draft'), COALESCE(rules, ''), COALESCE(region, ''),
	created_by, created_at, updated_at, enforced_at, COALESCE(description, ''), COALESCE(change_justification, ''),
	COALESCE(change_summary, ''), breaking_change, tags, version, enforcement, stages`

// ScanCompliancePolicy reads one policy.
func ScanCompliancePolicy(row interface{ Scan(...interface{}) error }) (*models.CompliancePolicy, error) {
	var p models.CompliancePolicy
	err := row.Scan(&p.ID, &p.TenantID, &p.Name, &p.Type, &p.Status, &p.Rules, &p.Region, &p.CreatedBy, &p.CreatedAt,
		&p.UpdatedAt, &p.EnforcedAt, &p.Description, &p.ChangeJustification, &p.ChangeSummary, &p.BreakingChange,
		(*pq.StringArray)(&p.Tags), &p.Version, &p.Enforcement,
		(*pq.StringArray)(&p.Stages))
	return &p, err
}

// GetPolicies lists the organization's policies, newest first; policyType
// may be empty for all.
func (s *CompliancePolicyService) GetPolicies(ctx context.Context, tenantID uuid.UUID, policyType string) ([]*models.CompliancePolicy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+CompliancePolicyColumns+` FROM compliance_policies
		WHERE tenant_id = $1 AND ($2 = '' OR type = $2) ORDER BY created_at DESC`, tenantID, policyType)
	if err != nil {
		return nil, fmt.Errorf("list policies: %w", err)
	}
	defer rows.Close()
	policies := []*models.CompliancePolicy{}
	for rows.Next() {
		p, err := ScanCompliancePolicy(rows)
		if err != nil {
			return nil, fmt.Errorf("read policy: %w", err)
		}
		policies = append(policies, p)
	}
	return policies, rows.Err()
}
