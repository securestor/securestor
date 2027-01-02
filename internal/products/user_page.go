package products

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/google/uuid"
)

// UserPage is what the users of one release are told (CRA Annex II). It has
// nothing in it that is not meant for them, so it can be published as it is.
type UserPage struct {
	Product             string `json:"product"`
	Version             string `json:"version"`
	ReleasedAt          string `json:"released_at"`   // YYYY-MM-DD
	SupportUntil        string `json:"support_until"` // YYYY-MM-DD
	Manufacturer        string `json:"manufacturer"`
	ManufacturerAddress string `json:"manufacturer_address"`
	SecurityContact     string `json:"security_contact"`
	IntendedPurpose     string `json:"intended_purpose"`
	UserInformation
}

// UserPage puts together what is recorded for a release. Without a
// manufacturer it names the tenant, as the other documents do.
func (s *Store) UserPage(ctx context.Context, tenantID, productID, releaseID uuid.UUID) (*UserPage, error) {
	info, err := s.UserInformation(ctx, tenantID, productID)
	if err != nil {
		return nil, err
	}
	p := UserPage{UserInformation: *info}
	var released, until sql.NullTime
	err = s.db.QueryRowContext(ctx, `
		SELECT p.name, r.version, r.released_at, r.support_until, COALESCE(NULLIF(btrim(p.manufacturer), ''), t.name),
			COALESCE(p.manufacturer_address, ''), COALESCE(p.security_contact, ''), COALESCE(p.intended_purpose, '')
		FROM product_releases r
		JOIN products p ON p.product_id = r.product_id AND p.tenant_id = r.tenant_id
		JOIN tenants t ON t.tenant_id = r.tenant_id
		WHERE r.tenant_id = $1 AND r.product_id = $2 AND r.release_id = $3`, tenantID, productID, releaseID).
		Scan(&p.Product, &p.Version, &released, &until, &p.Manufacturer, &p.ManufacturerAddress, &p.SecurityContact, &p.IntendedPurpose)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if released.Valid {
		p.ReleasedAt = released.Time.Format(dateLayout)
	}
	if until.Valid {
		p.SupportUntil = until.Time.Format(dateLayout)
	}
	return &p, nil
}

// pageWords are the headings of the page. The texts are the manufacturer's.
type pageWords struct {
	title, manufacturer, name, address, contact, website                 string
	reporting, reportTo, policy                                          string
	product, productName, version, productType, released                 string
	purpose, intended, functions, environment, properties                string
	risks, declaration, declarationAt                                    string
	support, supportUntil, supportKind                                   string
	instructions, instructionsAt, secureUse, dataEffects, updates, decom string
	autoUpdates, integration, sbom, legal                                string
	months                                                               [12]string
	date                                                                 string // day, month, year
}

var pageLanguages = map[string]pageWords{
	"en": {
		title: "Information for users", manufacturer: "Manufacturer", name: "Name", address: "Address", contact: "Contact", website: "Website",
		reporting: "Reporting a vulnerability", reportTo: "Report to", policy: "How we handle reports",
		product: "Product", productName: "Name", version: "Version", productType: "Type", released: "Released on",
		purpose: "Purpose and security", intended: "Intended purpose", functions: "Main functions", environment: "Security environment", properties: "Security properties",
		risks: "Risks", declaration: "EU declaration of conformity", declarationAt: "Available at",
		support: "Security support", supportUntil: "Security updates until", supportKind: "What we offer",
		instructions: "Instructions", instructionsAt: "Available at", secureUse: "Secure setup and use", dataEffects: "How changes can affect the security of data",
		updates: "Installing security updates", decom: "Taking the product out of use and removing your data",
		autoUpdates: "Turning off automatic security updates", integration: "For manufacturers who build it into their product",
		sbom:   "Software bill of materials (SBOM)",
		legal:  "Information under Annex II of Regulation (EU) 2024/2847 (Cyber Resilience Act).",
		months: [12]string{"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"},
		date:   "%d %s %d",
	},
	"da": {
		title: "Brugerinformation", manufacturer: "Fabrikant", name: "Navn", address: "Adresse", contact: "Kontakt", website: "Websted",
		reporting: "Indberetning af en sårbarhed", reportTo: "Indberet til", policy: "Sådan behandler vi indberetninger",
		product: "Produkt", productName: "Navn", version: "Version", productType: "Type", released: "Udgivet den",
		purpose: "Formål og sikkerhed", intended: "Tilsigtet formål", functions: "Vigtigste funktioner", environment: "Sikkerhedsmiljø", properties: "Sikkerhedsegenskaber",
		risks: "Risici", declaration: "EU-overensstemmelseserklæring", declarationAt: "Findes på",
		support: "Sikkerhedssupport", supportUntil: "Sikkerhedsopdateringer indtil", supportKind: "Det tilbyder vi",
		instructions: "Vejledning", instructionsAt: "Findes på", secureUse: "Sikker opsætning og brug", dataEffects: "Hvordan ændringer kan påvirke datasikkerheden",
		updates: "Installation af sikkerhedsopdateringer", decom: "Udfasning af produktet og fjernelse af dine data",
		autoUpdates: "Sådan slås automatiske sikkerhedsopdateringer fra", integration: "Til fabrikanter, der indbygger det i deres produkt",
		sbom:   "Softwarestykliste (SBOM)",
		legal:  "Oplysninger efter bilag II til forordning (EU) 2024/2847 (forordningen om cyberrobusthed).",
		months: [12]string{"januar", "februar", "marts", "april", "maj", "juni", "juli", "august", "september", "oktober", "november", "december"},
		date:   "%d. %s %d",
	},
}

// PageLanguage reports whether the page has headings in this language.
func PageLanguage(lang string) bool { _, ok := pageLanguages[lang]; return ok }

type pageItem struct{ Label, Text, Link string }

type pageSection struct {
	Title string
	Items []pageItem
}

// pageTemplate has no scripts and loads nothing. html/template escapes every
// text, and the policy stops the browser from running one if it did not.
var pageTemplate = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Name}} – {{.Title}}</title>
<style>
body { font: 16px/1.5 system-ui, sans-serif; color: #111; background: #fff; max-width: 46rem; margin: 2rem auto; padding: 0 1rem; }
h1 { font-size: 1.6rem; line-height: 1.25; margin: 0 0 1.5rem; }
h1 span { display: block; font-size: 1rem; font-weight: normal; color: #444; }
h2 { font-size: 1.15rem; margin: 1.75rem 0 .5rem; border-bottom: 1px solid #ccc; break-after: avoid; }
dt { font-weight: 600; margin-top: .6rem; break-after: avoid; }
dd { margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
a { color: #0645ad; }
footer { margin-top: 2.5rem; font-size: .85rem; color: #444; }
@media print { body { font-size: 11pt; max-width: none; margin: 0; padding: 0; } a { color: inherit; } }
</style>
</head>
<body>
<main>
<h1>{{.Name}}<span>{{.Title}}</span></h1>
{{range .Sections}}<section>
<h2>{{.Title}}</h2>
<dl>
{{range .Items}}{{if .Label}}<dt>{{.Label}}</dt>
{{end}}<dd>{{if .Link}}<a href="{{.Link}}" rel="noopener noreferrer">{{.Text}}</a>{{else}}{{.Text}}{{end}}</dd>
{{end}}</dl>
</section>
{{end}}</main>
<footer>{{.Legal}}</footer>
</body>
</html>
`))

// HTML is the page as one file, to print or to put on a website. What is not
// filled in is left out. An unknown language gives English headings.
func (p *UserPage) HTML(lang string) ([]byte, error) {
	w, ok := pageLanguages[lang]
	if !ok {
		lang, w = "en", pageLanguages["en"]
	}
	var sections []pageSection
	add := func(title string, items ...pageItem) {
		s := pageSection{Title: title}
		for _, it := range items {
			if it.Text != "" {
				s.Items = append(s.Items, it)
			}
		}
		if len(s.Items) > 0 {
			sections = append(sections, s)
		}
	}
	text := func(label, v string) pageItem { return pageItem{Label: label, Text: v} }
	link := func(label, v string) pageItem {
		v = strings.TrimPrefix(v, "mailto:")
		it := pageItem{Label: label, Text: v}
		if emailAddress(v) {
			it.Link = "mailto:" + v
		} else if httpsAddress(v) || strings.HasPrefix(v, "http://") {
			it.Link = v
		}
		return it
	}
	date := func(v string) string {
		t, err := time.Parse(dateLayout, v)
		if err != nil {
			return ""
		}
		return fmt.Sprintf(w.date, t.Day(), w.months[t.Month()-1], t.Year())
	}
	add(w.manufacturer, text(w.name, p.Manufacturer), text(w.address, p.ManufacturerAddress), link(w.contact, p.DigitalContact), link(w.website, p.Website))
	add(w.reporting, link(w.reportTo, p.SecurityContact), link(w.policy, p.DisclosurePolicyURL))
	add(w.product, text(w.productName, p.Product), text(w.version, p.Version), text(w.productType, p.ProductType), text(w.released, date(p.ReleasedAt)))
	add(w.purpose, text(w.intended, p.IntendedPurpose), text(w.functions, p.MainFunctions),
		text(w.environment, p.SecurityEnvironment), text(w.properties, p.SecurityProperties))
	add(w.risks, text("", p.Risks))
	add(w.declaration, link(w.declarationAt, p.DeclarationURL))
	add(w.support, text(w.supportUntil, date(p.SupportUntil)), text(w.supportKind, p.SupportKind))
	add(w.instructions, link(w.instructionsAt, p.InstructionsURL), text(w.secureUse, p.SecureUse), text(w.dataEffects, p.DataEffects),
		text(w.updates, p.InstallingUpdates), text(w.decom, p.Decommissioning), text(w.autoUpdates, p.AutoUpdatesOff), text(w.integration, p.Integration))
	add(w.sbom, link("", p.SBOMLocation))

	var b bytes.Buffer
	err := pageTemplate.Execute(&b, map[string]any{
		"Lang": lang, "Name": p.Product + " " + p.Version, "Title": w.title, "Sections": sections, "Legal": w.legal,
	})
	return b.Bytes(), err
}
