package products

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestUserInformationNormalize(t *testing.T) {
	in := UserInformation{DigitalContact: " help@example.com ", Website: "https://example.com", Risks: " <b>x</b>\n"}
	if err := in.Normalize(); err != nil || in.DigitalContact != "help@example.com" || in.Risks != "<b>x</b>" {
		t.Errorf("%+v %v", in, err)
	}
	for name, in := range map[string]UserInformation{
		"digital_contact":       {DigitalContact: "call us"},
		"website":               {Website: "http://example.com"},
		"disclosure_policy_url": {DisclosurePolicyURL: "https://user:pw@example.com"},
		"declaration_url":       {DeclarationURL: "javascript:alert(1)"},
		"instructions_url":      {InstructionsURL: "https://"},
		"product_type":          {ProductType: strings.Repeat("x", maxShort+1)},
		"sbom_location":         {SBOMLocation: "a\x00b"},
		"integration":           {Integration: strings.Repeat("ø", maxInformation+1)},
	} {
		if err := in.Normalize(); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := (&UserInformation{SecureUse: strings.Repeat("ø", maxInformation)}).Normalize(); err != nil {
		t.Errorf("characters, not bytes: %v", err)
	}
}

func TestInformationPoints(t *testing.T) {
	statuses := func(p Product, in UserInformation) (s []string) {
		for i, pt := range InformationPoints(&p, in) {
			if pt.Point != i+1 || pt.Missing == nil || (pt.Status == PointMissing) != (len(pt.Missing) > 0) {
				t.Errorf("%+v", pt)
			}
			s = append(s, pt.Status)
		}
		return s
	}
	c, m, o := PointComplete, PointMissing, PointOptional
	if got := statuses(Product{}, UserInformation{}); !reflect.DeepEqual(got, []string{m, m, m, m, m, o, m, m, o}) {
		t.Errorf("empty: %v", got)
	}
	p := Product{Manufacturer: "ACME", ManufacturerAddress: "Street 1", SecurityContact: "psirt@example.com", IntendedPurpose: "routing"}
	in := UserInformation{DigitalContact: "a@example.com", DisclosurePolicyURL: "https://example.com/cvd", ProductType: "GW-1",
		MainFunctions: "x", SecurityEnvironment: "x", SecurityProperties: "x", Risks: "x", SupportKind: "x", InstructionsURL: "https://example.com/manual"}
	if got := statuses(p, in); !reflect.DeepEqual(got, []string{c, c, c, c, c, o, c, c, o}) {
		t.Errorf("filled in: %v", got)
	}
	// Without an address each topic needs a text, except those that not every product has
	in.InstructionsURL, in.SecureUse, in.SBOMLocation = "", "x", "on request"
	points := InformationPoints(&p, in)
	if want := []string{"data_effects", "installing_updates", "decommissioning"}; !reflect.DeepEqual(points[7].Missing, want) || points[8].Status != c {
		t.Errorf("%+v", points[7:])
	}
}
