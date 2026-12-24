package repository

import (
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestLicenseFeatureCatalogQuery(t *testing.T) {
	q, args := licenseFeatureCatalogQuery("")
	if strings.Contains(q, "feature_category = $") || len(args) != 0 {
		t.Fatalf("no category: got %q %v", q, args)
	}
	if !strings.HasSuffix(q, "ORDER BY feature_category, feature_name") {
		t.Fatalf("missing ordering: %q", q)
	}

	q, args = licenseFeatureCatalogQuery("security")
	if !strings.Contains(q, "AND feature_category = $1 ORDER BY") {
		t.Fatalf("category filter: %q", q)
	}
	if !reflect.DeepEqual(args, []interface{}{"security"}) {
		t.Fatalf("args: %v", args)
	}
	if !strings.Contains(q, "COALESCE(description, '')") {
		t.Fatalf("nullable description must be coalesced: %q", q)
	}
}

func TestLicenseHistoryQuery(t *testing.T) {
	id := uuid.New()
	base := "SELECT x FROM license_notifications WHERE license_id = $1"

	q, args := licenseHistoryQuery(base, "status", "", id, 50)
	if q != base+" ORDER BY created_at DESC LIMIT $2" {
		t.Fatalf("unfiltered: %q", q)
	}
	if !reflect.DeepEqual(args, []interface{}{id, 50}) {
		t.Fatalf("unfiltered args: %v", args)
	}

	q, args = licenseHistoryQuery(base, "status", "pending", id, 10)
	if q != base+" AND status = $2 ORDER BY created_at DESC LIMIT $3" {
		t.Fatalf("filtered: %q", q)
	}
	if !reflect.DeepEqual(args, []interface{}{id, "pending", 10}) {
		t.Fatalf("filtered args: %v", args)
	}
}
