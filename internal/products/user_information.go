package products

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
)

// UserInformation is what Annex II of the Cyber Resilience Act asks to tell the
// users of a product, beyond what Product and Release hold. Everything is
// optional; InformationPoints says what is still missing. It is plain text and
// must never be shown as HTML.
type UserInformation struct {
	// 1: besides the name and the address of the manufacturer
	DigitalContact string `json:"digital_contact"` // e-mail address or https address
	Website        string `json:"website"`
	// 2: besides the security contact
	DisclosurePolicyURL string `json:"disclosure_policy_url"`
	// 3: besides the name and the version
	ProductType string `json:"product_type"`
	// 4: besides the intended purpose
	MainFunctions       string `json:"main_functions"`
	SecurityEnvironment string `json:"security_environment"`
	SecurityProperties  string `json:"security_properties"`
	// 5
	Risks string `json:"risks"`
	// 6
	DeclarationURL string `json:"declaration_url"`
	// 7: besides the end of support
	SupportKind string `json:"support_kind"`
	// 8: an address for everything, or a text for each
	InstructionsURL   string `json:"instructions_url"`
	SecureUse         string `json:"secure_use"`
	DataEffects       string `json:"data_effects"`
	InstallingUpdates string `json:"installing_updates"`
	Decommissioning   string `json:"decommissioning"`
	AutoUpdatesOff    string `json:"auto_updates_off"`
	Integration       string `json:"integration"`
	// 9
	SBOMLocation string `json:"sbom_location"`
}

// maxInformation is the length of a text, in characters.
const maxInformation = 5000

// Normalize trims and checks the texts and addresses.
func (in *UserInformation) Normalize() error {
	for _, f := range []struct {
		name  string
		value *string
		limit int
		check func(string) bool
		want  string
	}{
		{"digital_contact", &in.DigitalContact, maxShort, func(s string) bool { return emailAddress(s) || httpsAddress(s) }, "an email address or an https address"},
		{"website", &in.Website, maxShort, httpsAddress, "an https address"},
		{"disclosure_policy_url", &in.DisclosurePolicyURL, maxShort, httpsAddress, "an https address"},
		{"declaration_url", &in.DeclarationURL, maxShort, httpsAddress, "an https address"},
		{"instructions_url", &in.InstructionsURL, maxShort, httpsAddress, "an https address"},
		{"product_type", &in.ProductType, maxShort, nil, ""},
		{"sbom_location", &in.SBOMLocation, maxShort, nil, ""},
		{"main_functions", &in.MainFunctions, maxInformation, nil, ""},
		{"security_environment", &in.SecurityEnvironment, maxInformation, nil, ""},
		{"security_properties", &in.SecurityProperties, maxInformation, nil, ""},
		{"risks", &in.Risks, maxInformation, nil, ""},
		{"support_kind", &in.SupportKind, maxInformation, nil, ""},
		{"secure_use", &in.SecureUse, maxInformation, nil, ""},
		{"data_effects", &in.DataEffects, maxInformation, nil, ""},
		{"installing_updates", &in.InstallingUpdates, maxInformation, nil, ""},
		{"decommissioning", &in.Decommissioning, maxInformation, nil, ""},
		{"auto_updates_off", &in.AutoUpdatesOff, maxInformation, nil, ""},
		{"integration", &in.Integration, maxInformation, nil, ""},
	} {
		v := strings.TrimSpace(*f.value)
		*f.value = v
		switch {
		case utf8.RuneCountInString(v) > f.limit:
			return invalid("%s is too long (at most %d characters)", f.name, f.limit)
		case strings.ContainsRune(v, 0):
			return invalid("%s contains a character that cannot be stored", f.name)
		case v != "" && f.check != nil && !f.check(v):
			return invalid("%s must be %s", f.name, f.want)
		}
	}
	return nil
}

func emailAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s
}

func httpsAddress(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(s, " \t\r\n")
}

// Statuses of a point of Annex II.
const (
	PointComplete = "complete"
	PointMissing  = "missing"
	PointOptional = "optional" // empty, and only needed if it applies to the product
)

// InformationPoint says how far one of the nine points of Annex II is filled in.
type InformationPoint struct {
	Point   int      `json:"point"`
	Status  string   `json:"status"`
	Missing []string `json:"missing"` // names of fields, of UserInformation or Product
}

// InformationPoints checks the nine points of Annex II for a product. What
// belongs to a version, its number and the end of its support, is not checked.
func InformationPoints(p *Product, in UserInformation) []InformationPoint {
	type field struct{ name, value string }
	out := make([]InformationPoint, 0, 9)
	required := func(fields ...field) {
		pt := InformationPoint{Point: len(out) + 1, Status: PointComplete, Missing: []string{}}
		for _, f := range fields {
			if f.value == "" {
				pt.Status, pt.Missing = PointMissing, append(pt.Missing, f.name)
			}
		}
		out = append(out, pt)
	}
	optional := func(value string) {
		pt := InformationPoint{Point: len(out) + 1, Status: PointComplete, Missing: []string{}}
		if value == "" {
			pt.Status = PointOptional
		}
		out = append(out, pt)
	}
	required(field{"manufacturer", p.Manufacturer}, field{"manufacturer_address", p.ManufacturerAddress}, field{"digital_contact", in.DigitalContact})
	required(field{"security_contact", p.SecurityContact}, field{"disclosure_policy_url", in.DisclosurePolicyURL})
	required(field{"product_type", in.ProductType})
	required(field{"intended_purpose", p.IntendedPurpose}, field{"main_functions", in.MainFunctions},
		field{"security_environment", in.SecurityEnvironment}, field{"security_properties", in.SecurityProperties})
	required(field{"risks", in.Risks})
	optional(in.DeclarationURL)
	required(field{"support_kind", in.SupportKind})
	if in.InstructionsURL != "" {
		required()
	} else {
		required(field{"secure_use", in.SecureUse}, field{"data_effects", in.DataEffects},
			field{"installing_updates", in.InstallingUpdates}, field{"decommissioning", in.Decommissioning})
	}
	optional(in.SBOMLocation)
	return out
}

// UserInformation returns what is recorded for the users of a product.
func (s *Store) UserInformation(ctx context.Context, tenantID, id uuid.UUID) (*UserInformation, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx, `SELECT user_information FROM products WHERE tenant_id = $1 AND product_id = $2`, tenantID, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var in UserInformation
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("user information of product %s: %w", id, err)
	}
	return &in, nil
}

// SetUserInformation replaces it. UpdateProduct leaves it alone, so a client
// that does not know it cannot erase it.
func (s *Store) SetUserInformation(ctx context.Context, tenantID, id uuid.UUID, in UserInformation) (*UserInformation, error) {
	if err := in.Normalize(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE products SET user_information = $3, updated_at = NOW()
		WHERE tenant_id = $1 AND product_id = $2`, tenantID, id, raw)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, ErrNotFound
	}
	return &in, nil
}
