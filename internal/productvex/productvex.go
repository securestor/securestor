// Package productvex gathers what vulnerability statements about a product are
// built from: its releases, their artifacts, scans, findings and risk waivers.
package productvex

import (
	"context"
	"database/sql"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/findings"
	"github.com/securestor/securestor/internal/products"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/vex"
)

// Loader gathers it.
type Loader struct {
	repo     *repository.VEXRepository
	products *products.Store
	findings *findings.Store
	Now      func() time.Time
}

// NewLoader reads from db.
func NewLoader(db *sql.DB) *Loader {
	return &Loader{repo: repository.NewVEXRepository(db), products: products.NewStore(db), findings: findings.NewStore(db), Now: time.Now}
}

// Data is a product with its releases and their artifacts.
type Data struct {
	Product  *products.Product
	Releases []products.Release // with Artifacts
	VEX      vex.Product
	Assessed map[uuid.UUID][]vex.Assessment
	Rows     []findings.Row
	Waivers  []findings.Waiver
}

// TenantName is the publisher when a product names no manufacturer.
func (e *Loader) TenantName(ctx context.Context, tenantID uuid.UUID) string {
	name, err := e.repo.TenantName(ctx, tenantID)
	if err != nil {
		return "SecureStor"
	}
	return name
}

// Assess loads the findings, scans and waivers of the given artifacts.
func (e *Loader) Assess(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]time.Time, []findings.Row, []findings.Waiver, map[uuid.UUID][]vex.Assessment, error) {
	scanned, err := e.findings.ScannedAt(ctx, tenantID, ids)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	rows, err := e.findings.ArtifactRows(ctx, tenantID, ids)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	waivers, err := e.findings.ActiveWaivers(ctx, tenantID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return scanned, rows, waivers, vex.Assess(rows, waivers, e.Now()), nil
}

// Artifact is a release's artifact with the time of its last scan.
func Artifact(a products.ReleaseArtifact, releasedAt *time.Time, scanned map[uuid.UUID]time.Time) vex.Artifact {
	va := vex.Artifact{ID: a.ID, Name: a.Name, Version: a.Version, Type: a.Type, Checksum: a.Checksum, Filename: a.Filename,
		RepoID: a.RepositoryID, ReleasedAt: releasedAt}
	if t, ok := scanned[a.ID]; ok {
		va.ScannedAt = &t
	}
	return va
}

// Product loads a product, its releases that are or were on the market, and the
// vulnerabilities of their artifacts. namespace is the publisher's URL unless
// the product has a contact page.
func (e *Loader) Product(ctx context.Context, tenantID, productID uuid.UUID, namespace string) (*Data, error) {
	p, err := e.products.GetProduct(ctx, tenantID, productID)
	if err != nil {
		return nil, err
	}
	list, err := e.products.ListReleases(ctx, tenantID, productID)
	if err != nil {
		return nil, err
	}
	d := &Data{Product: p}
	var ids []uuid.UUID
	for _, r := range list {
		full, err := e.products.GetRelease(ctx, tenantID, productID, r.ID)
		if err != nil {
			return nil, err
		}
		if full.Status == products.ReleasePlanned {
			continue // not on the market
		}
		d.Releases = append(d.Releases, *full)
		for _, a := range full.Artifacts {
			ids = append(ids, a.ID)
		}
	}
	scanned, rows, waivers, assessed, err := e.Assess(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	d.Rows, d.Waivers, d.Assessed = rows, waivers, assessed

	if contact := p.SecurityContact; strings.HasPrefix(contact, "https://") || strings.HasPrefix(contact, "http://") {
		if u, err := url.Parse(contact); err == nil {
			namespace = u.Scheme + "://" + u.Host
		}
	}
	manufacturer := p.Manufacturer
	if manufacturer == "" {
		manufacturer = e.TenantName(ctx, tenantID)
	}
	d.VEX = vex.Product{ID: p.ID, Name: p.Name, Manufacturer: manufacturer, Namespace: namespace}
	for _, r := range d.Releases {
		vr := vex.Release{ID: r.ID, Version: r.Version, ReleasedAt: r.ReleasedAt, CreatedAt: r.CreatedAt}
		for _, a := range r.Artifacts {
			vr.Artifacts = append(vr.Artifacts, Artifact(a, r.ReleasedAt, scanned))
		}
		d.VEX.Releases = append(d.VEX.Releases, vr)
	}
	return d, nil
}

var unsafeFilename = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// Filename makes a safe download name.
func Filename(s string) string { return unsafeFilename.ReplaceAllString(s, "_") }

// BaseURL is the URL the caller reached this server at.
func BaseURL(c *gin.Context) string {
	scheme := "http"
	if c.Request.TLS != nil {
		scheme = "https"
	}
	if p := c.GetHeader("X-Forwarded-Proto"); p == "https" || p == "http" {
		scheme = p
	}
	host := c.Request.Host
	if host == "" {
		host = "localhost"
	}
	return scheme + "://" + host
}
