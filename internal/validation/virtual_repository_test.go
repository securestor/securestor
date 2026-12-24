package validation

import (
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

func TestVirtualRepositoryValidation(t *testing.T) {
	member := uuid.New()
	ok := &models.CreateRepositoryRequest{Name: "npm-all", Type: "npm", RepositoryType: "virtual",
		Members: []uuid.UUID{member}, DeployRepositoryID: &member}
	if err := ValidateCreateRepository(ok); err != nil {
		t.Fatalf("virtual: %v", err)
	}
	for name, req := range map[string]*models.CreateRepositoryRequest{
		"virtual with upstream":  {Name: "npm-all", Type: "npm", RepositoryType: "virtual", RemoteURL: "https://registry.npmjs.org"},
		"virtual with storage":   {Name: "npm-all", Type: "npm", RepositoryType: "virtual", CloudProvider: "aws"},
		"members on a local one": {Name: "npm-local", Type: "npm", RepositoryType: "local", Members: []uuid.UUID{member}},
	} {
		if err := ValidateCreateRepository(req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
