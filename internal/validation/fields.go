package validation

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Longest values the database holds, in characters.
const (
	MaxArtifactName    = 255
	MaxArtifactVersion = 255
	MaxArtifactLicense = 100
	MaxArtifactTag     = 100
)

// ArtifactFields checks the text a client gives an artifact, so that a value the database
// cannot hold is refused with a reason before anything is stored.
func ArtifactFields(name, version, license string, tags []string) error {
	if err := textField("name", name, MaxArtifactName, true); err != nil {
		return err
	}
	if err := textField("version", version, MaxArtifactVersion, true); err != nil {
		return err
	}
	if err := textField("license", license, MaxArtifactLicense, false); err != nil {
		return err
	}
	for _, t := range tags {
		if err := textField("tag", t, MaxArtifactTag, true); err != nil {
			return err
		}
	}
	return nil
}

func textField(what, v string, max int, required bool) error {
	if required && strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s must not be blank", what)
	}
	if !utf8.ValidString(v) {
		return fmt.Errorf("%s is not valid UTF-8", what)
	}
	if n := utf8.RuneCountInString(v); n > max {
		return fmt.Errorf("%s is %d characters long; at most %d are allowed", what, n, max)
	}
	if strings.ContainsFunc(v, unicode.IsControl) {
		return fmt.Errorf("%s must not contain control characters", what)
	}
	return nil
}
