package handlers

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/models"
)

func filterFrom(t *testing.T, query string) (*models.ArtifactFilter, error) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("GET", "/artifacts?"+query, nil)
	return artifactListFilter(c)
}

func TestArtifactListFilterDefaultsAndBounds(t *testing.T) {
	f, err := filterFrom(t, "")
	if err != nil || f.Limit != defaultArtifactPageSize || f.Offset != 0 {
		t.Fatalf("defaults: %+v %v", f, err)
	}
	f, err = filterFrom(t, "limit=100000&offset=40")
	if err != nil || f.Limit != maxArtifactPageSize || f.Offset != 40 {
		t.Fatalf("limit must be capped: %+v %v", f, err)
	}
	for _, bad := range []string{"limit=0", "limit=x", "offset=-1", "vulnerabilities=lots", "compliance=green",
		"legal_hold=maybe", "repository_id=abc", "sort_order=up", "uploaded_after=yesterday"} {
		if _, err := filterFrom(t, bad); err == nil {
			t.Errorf("%s should be rejected", bad)
		}
	}
}

func TestArtifactListFilterParsesEverything(t *testing.T) {
	f, err := filterFrom(t, "search=+core+&type=npm,maven&tag=release&compliance=compliant,pending"+
		"&vulnerabilities=critical&legal_hold=true&uploaded_after=2026-01-01&sort_by=name&sort_order=desc")
	if err != nil {
		t.Fatal(err)
	}
	if f.Search != "core" || len(f.Types) != 2 || f.Tags[0] != "release" || len(f.ComplianceStatus) != 2 ||
		f.Vulnerabilities != "critical" || f.LegalHold == nil || !*f.LegalHold || f.SortBy != "name" || f.SortOrder != "desc" {
		t.Fatalf("filter %+v", f)
	}
	if !f.CreatedAfter.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("uploaded_after %v", f.CreatedAfter)
	}
	// The repository view's older camelCase parameters still work.
	f, err = filterFrom(t, "complianceStatus=review&sortBy=size&sortOrder=asc")
	if err != nil || f.ComplianceStatus[0] != "review" || f.SortBy != "size" || f.SortOrder != "asc" {
		t.Fatalf("camelCase: %+v %v", f, err)
	}
}

func TestArtifactExportRowIsSafeForSpreadsheets(t *testing.T) {
	by := "=HYPERLINK(\"http://evil\")"
	row := artifactExportRow(&models.Artifact{
		Name: "=cmd|' /C calc'!A0", Version: "1.0", Tags: []string{"@evil", "ok"}, UploadedBy: &by,
		Vulnerabilities: &models.Vulnerability{ScanStatus: "completed", Critical: 2, Malware: 1},
		LegalHold:       "active",
	})
	if len(row) != len(artifactExportHeader) {
		t.Fatalf("row has %d cells, header %d", len(row), len(artifactExportHeader))
	}
	for _, i := range []int{0, 6, 10} {
		if row[i][0] != '\'' {
			t.Errorf("cell %d (%q) must be neutralised", i, row[i])
		}
	}
	if row[11] != "pending" || row[12] != "completed" || row[14] != "2" || row[18] != "1" || row[19] != "active" {
		t.Fatalf("row %v", row)
	}
	unscanned := artifactExportRow(&models.Artifact{Name: "x"})
	if unscanned[12] != "unscanned" || unscanned[14] != "" {
		t.Fatalf("unscanned row %v", unscanned)
	}
}
