package repository

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
)

func TestBuildArtifactListQueryTenantOnly(t *testing.T) {
	q, err := buildArtifactListQuery(uuid.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(q.where) != 1 || q.where[0] != "a.tenant_id = $1" || q.needScan || q.needCompliance {
		t.Fatalf("query %+v", q)
	}
	from := q.from(q.needCompliance, q.needScan)
	if strings.Contains(from, "LATERAL") {
		t.Fatal("an unfiltered count must not join the scan or audit laterals")
	}
}

func TestBuildArtifactListQueryFilters(t *testing.T) {
	hold := true
	repo := uuid.New()
	q, err := buildArtifactListQuery(uuid.New(), &models.ArtifactFilter{
		Search:           "50%_off",
		RepositoryID:     &repo,
		Types:            []string{"npm", "maven"},
		Tags:             []string{"release"},
		ComplianceStatus: []string{"compliant", "pending"},
		Vulnerabilities:  "critical",
		LegalHold:        &hold,
		SortBy:           "critical",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !q.needScan || !q.needCompliance {
		t.Fatalf("filters on scan and audit need their laterals: %+v", q)
	}
	where := strings.Join(q.where, " AND ")
	for _, want := range []string{
		"a.name ILIKE $2", "a.repository_id = $3", "a.type = ANY($4)", "t.tag = ANY($5)",
		"ca.status = ANY($6)", "ca.audit_id IS NULL", "ls.critical > 0", "legal_holds",
	} {
		if !strings.Contains(where, want) {
			t.Errorf("where clause lacks %q:\n%s", want, where)
		}
	}
	if q.args[1] != `%50\%\_off%` {
		t.Errorf("LIKE wildcards in the search must be escaped, got %v", q.args[1])
	}
	// Every user value is a bind parameter, never part of the SQL text.
	if strings.Contains(where, "npm") || strings.Contains(where, "release") {
		t.Error("filter values must not be inlined into the SQL")
	}
}

func TestBuildArtifactListQueryRejectsUnknownVulnerabilityFilter(t *testing.T) {
	_, err := buildArtifactListQuery(uuid.New(), &models.ArtifactFilter{Vulnerabilities: "x'; DROP TABLE artifacts"})
	if !errors.Is(err, ErrInvalidFilter) {
		t.Fatalf("err = %v", err)
	}
}

func TestBuildArtifactListQueryVulnerabilityStates(t *testing.T) {
	want := map[string]string{
		"high":                "ls.critical + ls.high > 0",
		"any":                 "ls.total > 0",
		"has_vulnerabilities": "ls.total > 0",
		"none":                "ls.total = 0 AND ls.malware = 0",
		"malware":             "ls.malware > 0",
		"failed":              "ls.status = 'failed'",
		"unscanned":           "ls.scan_id IS NULL",
	}
	for filter, clause := range want {
		q, err := buildArtifactListQuery(uuid.New(), &models.ArtifactFilter{Vulnerabilities: filter})
		if err != nil {
			t.Fatalf("%s: %v", filter, err)
		}
		if !strings.Contains(strings.Join(q.where, " "), clause) {
			t.Errorf("%s: where lacks %q", filter, clause)
		}
	}
}

func TestArtifactOrderBy(t *testing.T) {
	cases := []struct {
		filter *models.ArtifactFilter
		want   string
	}{
		{nil, "ORDER BY a.uploaded_at DESC, a.artifact_id DESC"},
		{&models.ArtifactFilter{SortBy: "name"}, "ORDER BY a.name ASC, a.artifact_id ASC"},
		{&models.ArtifactFilter{SortBy: "name", SortOrder: "desc"}, "ORDER BY a.name DESC, a.artifact_id DESC"},
		{&models.ArtifactFilter{SortBy: "downloads"}, "ORDER BY a.downloads DESC, a.artifact_id DESC"},
		{&models.ArtifactFilter{SortBy: "uploaded_at", SortOrder: "asc"}, "ORDER BY a.uploaded_at ASC, a.artifact_id ASC"},
		{&models.ArtifactFilter{SortBy: "a.name; DROP TABLE x"}, "ORDER BY a.uploaded_at DESC, a.artifact_id DESC"},
	}
	for _, c := range cases {
		if got := artifactOrderBy(c.filter); got != c.want {
			t.Errorf("artifactOrderBy(%+v) = %q, want %q", c.filter, got, c.want)
		}
	}
}
