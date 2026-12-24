// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package semantic compares package versions by the rules of each ecosystem.
// It is copied from github.com/google/osv-scalibr; see README.md.
package semantic

import (
	"errors"
	"fmt"
)

// ErrUnsupportedEcosystem is returned for unsupported ecosystems.
var ErrUnsupportedEcosystem = errors.New("unsupported ecosystem")

// ErrInvalidVersion is returned for malformed version strings.
var ErrInvalidVersion = errors.New("invalid version")

// Parse reads str as a version of the ecosystem (an OSV ecosystem name).
func Parse(str string, ecosystem string) (Version, error) {
	switch ecosystem {
	case "crates.io", "Go", "npm":
		return ParseSemverVersion(str), nil
	case "Maven":
		return ParseMavenVersion(str), nil
	case "NuGet":
		return ParseNuGetVersion(str), nil
	case "Packagist":
		return ParsePackagistVersion(str), nil
	case "PyPI":
		return ParsePyPIVersion(str)
	case "RubyGems":
		return ParseRubyGemsVersion(str), nil
	}
	return nil, fmt.Errorf("%w %s", ErrUnsupportedEcosystem, ecosystem)
}
