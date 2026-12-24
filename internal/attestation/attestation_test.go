package attestation

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

const digest = "3a5b4f1c0e8d2f7a9b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a"

const slsaV1 = `{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "app.tar.gz", "digest": {"sha256": "` + digest + `"}}],
  "predicateType": "https://slsa.dev/provenance/v1",
  "predicate": {
    "buildDefinition": {
      "buildType": "https://actions.github.io/buildtypes/workflow/v1",
      "externalParameters": {"workflow": {"repository": "https://github.com/acme/app", "path": ".github/workflows/release.yml"}}
    },
    "runDetails": {"builder": {"id": "https://github.com/actions/runner/github-hosted"}}
  }
}`

func TestParseStatementAndDSSE(t *testing.T) {
	p, err := Parse([]byte(slsaV1))
	if err != nil {
		t.Fatal(err)
	}
	if p.Signed || p.Statement.PredicateType != "https://slsa.dev/provenance/v1" {
		t.Errorf("statement: %+v", p)
	}
	if p.BuilderID != "https://github.com/actions/runner/github-hosted" || p.SourceURI != "https://github.com/acme/app" {
		t.Errorf("SLSA v1 details: builder %q source %q", p.BuilderID, p.SourceURI)
	}
	if !p.Matches("sha256:"+strings.ToUpper(digest)) || p.Matches("sha256:"+strings.Repeat("0", 64)) || p.Matches("") {
		t.Error("digest matching")
	}

	env := `{"payloadType": "application/vnd.in-toto+json", "payload": "` +
		base64.StdEncoding.EncodeToString([]byte(slsaV1)) + `", "signatures": [{"keyid": "k", "sig": "abc"}]}`
	p, err = Parse([]byte(env))
	if err != nil || !p.Signed || !p.Matches(digest) {
		t.Errorf("DSSE envelope: %+v %v", p, err)
	}

	v02 := `{"_type": "https://in-toto.io/Statement/v0.1", "subject": [{"name": "x", "digest": {"sha256": "` + digest + `"}}],
	  "predicateType": "https://slsa.dev/provenance/v0.2",
	  "predicate": {"builder": {"id": "https://gitlab.com/runner"}, "invocation": {"configSource": {"uri": "git+https://gitlab.com/acme/app"}}}}`
	if p, err := Parse([]byte(v02)); err != nil || p.BuilderID != "https://gitlab.com/runner" || p.SourceURI != "git+https://gitlab.com/acme/app" {
		t.Errorf("SLSA v0.2: %+v %v", p, err)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"not json":         `nope`,
		"not in-toto":      `{"_type": "something", "subject": [{"digest": {"sha256": "x"}}], "predicateType": "p"}`,
		"no subject":       `{"_type": "https://in-toto.io/Statement/v1", "subject": [], "predicateType": "p"}`,
		"no predicateType": `{"_type": "https://in-toto.io/Statement/v1", "subject": [{"digest": {"sha256": "x"}}]}`,
		"wrong DSSE type":  `{"payloadType": "text/plain", "payload": "e30="}`,
		"bad base64":       `{"payloadType": "application/vnd.in-toto+json", "payload": "%%%"}`,
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := Parse(make([]byte, MaxBytes+1)); !errors.Is(err, ErrInvalid) {
		t.Error("oversized document accepted")
	}
}
