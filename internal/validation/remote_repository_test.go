package validation

import (
	"github.com/securestor/securestor/internal/remoteupstream"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/models"
)

func TestRemoteRepositoryUpstreams(t *testing.T) {
	req := func(typ, url string) *models.CreateRepositoryRequest {
		return &models.CreateRepositoryRequest{Name: "remote-" + typ, Type: typ, RepositoryType: "remote", RemoteURL: url}
	}
	if err := ValidateCreateRepository(req("pypi", "https://pypi.org")); err != nil {
		t.Errorf("PyPI: %v", err)
	}
	if err := ValidateCreateRepository(req("npm", "https://registry.npmjs.org")); err != nil {
		t.Errorf("npm: %v", err)
	}
	if err := ValidateCreateRepository(req("pypi", "https://nexus.example.com/repository/pypi")); err == nil ||
		!strings.Contains(err.Error(), "https://pypi.org") {
		t.Errorf("private mirror: %v", err)
	}
	if err := ValidateCreateRepository(req("generic", "https://example.com/files")); err == nil ||
		!strings.Contains(err.Error(), "not supported") {
		t.Errorf("generic remote: %v", err)
	}
	local := &models.CreateRepositoryRequest{Name: "libs", Type: "generic", RepositoryType: "local"}
	if err := ValidateCreateRepository(local); err != nil {
		t.Errorf("local: %v", err)
	}
}

func TestRemoteURLWithCredentialsOrPortIsRefused(t *testing.T) {
	for url, ok := range map[string]bool{
		"https://registry.npmjs.org": true, "https://registry.npmjs.org:443/": true,
		"https://evil@registry.npmjs.org": false, "https://u:p@registry.npmjs.org": false, "https://registry.npmjs.org:8443": false,
	} {
		if err := remoteupstream.Check("npm", url); (err == nil) != ok {
			t.Errorf("%s: %v", url, err)
		}
	}
}
