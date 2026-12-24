package service

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

// Field names in a user update come from the request body. Anything outside
// the allowlist must be refused before it reaches the SQL.
func TestUpdateUserRefusesFieldsOutsideAllowlist(t *testing.T) {
	s := &UserManagementService{} // no database: refusals must happen first
	for _, field := range []string{
		"is_super_admin",
		"password_hash",
		"tenant_id",
		"sub",
		"is_active = true, is_super_admin",
		"email = 'x' WHERE 1=1; --",
	} {
		_, err := s.UpdateUserInTenant(context.Background(), uuid.New(), uuid.New(), map[string]interface{}{field: true})
		if !errors.Is(err, ErrFieldNotUpdatable) {
			t.Errorf("field %q: err = %v, want ErrFieldNotUpdatable", field, err)
		}
	}
}
