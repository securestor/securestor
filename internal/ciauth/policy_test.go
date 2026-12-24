package ciauth

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	in, err := Normalize(PolicyInput{
		Name: " Firmware-Nightly ", Provider: "GitHub", Audience: "securestor",
		ClaimRules: map[string]string{"repository": "epos/firmware", "ref": "refs/heads/main"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if in.Name != "firmware-nightly" || in.Issuer != "https://token.actions.githubusercontent.com" ||
		in.Role != "developer" || in.TokenTTLSeconds != DefaultTokenTTL || !*in.Enabled {
		t.Fatalf("defaults: %+v", in)
	}

	bad := []struct {
		in   PolicyInput
		want string
	}{
		{PolicyInput{Name: "x", Provider: "github", Audience: "a", ClaimRules: map[string]string{"ref": "refs/heads/main"}}, "must pin"},
		{PolicyInput{Name: "x", Provider: "github", Audience: "a", ClaimRules: map[string]string{"repository": "*"}}, "must pin"},
		{PolicyInput{Name: "x", Provider: "github", Audience: "a", ClaimRules: map[string]string{"repository_owner": "*poc"}}, "must pin"},
		{PolicyInput{Name: "x", Provider: "gitlab", Audience: "a", ClaimRules: map[string]string{"repository": "epos/fw"}}, "project_path"},
		{PolicyInput{Name: "x", Provider: "github", Audience: "a", ClaimRules: map[string]string{"repository": "a/b", "aud": "x"}}, "checked by SecureStor"},
		{PolicyInput{Name: "x", Provider: "generic", Issuer: "http://ci.example.com", Audience: "a", ClaimRules: map[string]string{"sub": "job"}}, "https"},
		{PolicyInput{Name: "x", Provider: "generic", Audience: "a", ClaimRules: map[string]string{"sub": "job"}}, "https"}, // generic has no default issuer
		{PolicyInput{Name: "x", Provider: "github", Audience: "a b", ClaimRules: map[string]string{"repository": "a/b"}}, "audience"},
		{PolicyInput{Name: "x", Provider: "github", Audience: "a", Role: "admin", ClaimRules: map[string]string{"repository": "a/b"}}, "role"},
		{PolicyInput{Name: "x", Provider: "github", Audience: "a", TokenTTLSeconds: 7200, ClaimRules: map[string]string{"repository": "a/b"}}, "token_ttl"},
		{PolicyInput{Name: "-x", Provider: "github", Audience: "a", ClaimRules: map[string]string{"repository": "a/b"}}, "name"},
		{PolicyInput{Name: "x", Provider: "travis", Audience: "a", ClaimRules: map[string]string{"sub": "a"}}, "provider"},
	}
	for _, tc := range bad {
		_, err := Normalize(tc.in)
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Normalize(%+v) = %v, want %q", tc.in, err, tc.want)
		}
	}
}

func TestGlobAndMatches(t *testing.T) {
	for _, tc := range []struct {
		pattern, value string
		want           bool
	}{
		{"refs/heads/main", "refs/heads/main", true},
		{"refs/heads/main", "refs/heads/main2", false},
		{"refs/heads/*", "refs/heads/release/1.4", true},
		{"refs/tags/v*", "refs/heads/v1", false},
		{"epos/*-firmware", "epos/audio-firmware", true},
		{"epos/*-firmware", "epos/audio-firmware-x", false},
		{"*", "", true},
		{"a*b*c", "axxbyyc", true},
		{"a*b*c", "axxcyyb", false},
	} {
		if got := Glob(tc.pattern, tc.value); got != tc.want {
			t.Errorf("Glob(%q, %q) = %v", tc.pattern, tc.value, got)
		}
	}
	claims := map[string]any{"repository": "epos/firmware", "ref": "refs/heads/main", "ref_protected": true, "run_number": float64(42), "groups": []any{"x"}}
	if !Matches(map[string]string{"repository": "epos/firmware", "ref_protected": "true", "run_number": "4*"}, claims) {
		t.Error("strings, booleans and numbers match")
	}
	if Matches(map[string]string{"repository": "epos/firmware", "environment": "*"}, claims) {
		t.Error("a missing claim never matches, not even '*'")
	}
	if Matches(map[string]string{"groups": "*"}, claims) {
		t.Error("lists cannot be matched")
	}
	if Matches(nil, claims) {
		t.Error("no rules, no match")
	}
}

func TestChoosePolicy(t *testing.T) {
	policies := []Policy{
		{Name: "a-release", Audience: "securestor", ClaimRules: map[string]string{"repository": "epos/fw", "ref": "refs/tags/*"}},
		{Name: "b-nightly", Audience: "securestor", ClaimRules: map[string]string{"repository": "epos/fw", "ref": "refs/heads/main"}},
		{Name: "c-other-aud", Audience: "other", ClaimRules: map[string]string{"repository": "epos/fw"}},
	}
	claims := map[string]any{"repository": "epos/fw", "ref": "refs/heads/main"}
	if p, ok := choose(policies, []string{"securestor"}, claims); !ok || p.Name != "b-nightly" {
		t.Fatalf("choose = %v %v", p.Name, ok)
	}
	if p, ok := choose(policies, []string{"other"}, claims); !ok || p.Name != "c-other-aud" {
		t.Fatalf("audience picks the policy: %v %v", p.Name, ok)
	}
	if _, ok := choose(policies, []string{"nobody"}, claims); ok {
		t.Fatal("wrong audience")
	}
}

func TestRunDetails(t *testing.T) {
	gh := Run(ProviderGitHub, "https://token.actions.githubusercontent.com", map[string]string{
		"repository": "epos/fw", "run_id": "991", "run_attempt": "2", "sha": "abc1234", "ref": "refs/heads/main",
	})
	if gh.RunURL != "https://github.com/epos/fw/actions/runs/991/attempts/2" || gh.Commit != "abc1234" || gh.Ref != "refs/heads/main" {
		t.Fatalf("github: %+v", gh)
	}
	ghes := Run(ProviderGitHub, "https://git.corp.example/_services/token", map[string]string{"repository": "a/b", "run_id": "1"})
	if ghes.RunURL != "https://git.corp.example/a/b/actions/runs/1" {
		t.Fatalf("github enterprise: %+v", ghes)
	}
	gl := Run(ProviderGitLab, "https://gitlab.com", map[string]string{
		"project_path": "epos/fw", "pipeline_id": "77", "sha": "def", "ref": "main", "ref_type": "branch",
	})
	if gl.RunURL != "https://gitlab.com/epos/fw/-/pipelines/77" || gl.Ref != "refs/heads/main" {
		t.Fatalf("gitlab: %+v", gl)
	}
	if tag := Run(ProviderGitLab, "https://gitlab.com", map[string]string{"ref": "v1.4.0", "ref_type": "tag"}); tag.Ref != "refs/tags/v1.4.0" {
		t.Fatalf("gitlab tag: %+v", tag)
	}
}

func TestKeptClaims(t *testing.T) {
	kept := keptClaims(map[string]any{"sub": "x", "exp": float64(1), "groups": []any{"a"}, "long": strings.Repeat("y", 900)})
	if kept["sub"] != "x" || kept["exp"] != "" || kept["groups"] != "" || len(kept["long"]) != 500 {
		t.Fatalf("kept = %v", kept)
	}
}

func TestMoreProviders(t *testing.T) {
	ok := func(in PolicyInput) {
		t.Helper()
		if _, err := Normalize(in); err != nil {
			t.Errorf("%s: %v", in.Provider, err)
		}
	}
	bad := func(in PolicyInput, want string) {
		t.Helper()
		if _, err := Normalize(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s %v: got %v, want %q", in.Provider, in.ClaimRules, err, want)
		}
	}
	p := func(provider, issuer string, rules map[string]string) PolicyInput {
		return PolicyInput{Name: "x", Provider: provider, Issuer: issuer, Audience: "securestor", ClaimRules: rules}
	}
	bb := "https://api.bitbucket.org/2.0/workspaces/acme/pipelines-config/identity/oidc"
	ok(p(ProviderBitbucket, bb, map[string]string{"repositoryUuid": "{1234}"}))
	ok(p(ProviderBitbucket, bb, map[string]string{"sub": "{1234}:*"}))
	bad(p(ProviderBitbucket, "", map[string]string{"repositoryUuid": "{1234}"}), "issuer is required")
	bad(p(ProviderBitbucket, "https://evil.example/oidc", map[string]string{"repositoryUuid": "{1234}"}), "issuer must look like")
	bad(p(ProviderBitbucket, bb, map[string]string{"branchName": "main"}), "repositoryUuid or sub")

	cc := "https://oidc.circleci.com/org/0b8e2d2c-9a3e-4f6b-9d0a-1b2c3d4e5f60"
	ok(p(ProviderCircleCI, cc, map[string]string{"oidc.circleci.com/project-id": "8f1a0c2e-0000-4000-8000-000000000001", "oidc.circleci.com/ssh-rerun": "false"}))
	bad(p(ProviderCircleCI, cc, map[string]string{"oidc.circleci.com/vcs-ref": "refs/heads/main"}), "project-id")

	ok(p(ProviderBuildkite, "", map[string]string{"organization_slug": "acme", "pipeline_slug": "firmware"}))
	bad(p(ProviderBuildkite, "", map[string]string{"organization_slug": "acme"}), "pipeline_id or pipeline_slug") // any pipeline of the org
	bad(p(ProviderBuildkite, "", map[string]string{"pipeline_slug": "firmware"}), "organization_id or organization_slug")

	ok(p(ProviderAzureDevOps, "https://vstoken.dev.azure.com/0b8e2d2c-9a3e-4f6b-9d0a-1b2c3d4e5f60", map[string]string{"sub": "sc://acme/firmware/securestor"}))
	bad(p(ProviderAzureDevOps, "https://vstoken.dev.azure.com/acme", map[string]string{"sub": "sc://acme/firmware/securestor"}), "issuer must look like")

	ok(p(ProviderJenkins, "https://jenkins.acme.example/oidc", map[string]string{"sub": "https://jenkins.acme.example/job/firmware/"}))
	bad(p(ProviderJenkins, "", map[string]string{"sub": "x"}), "issuer is required")
	bad(p("travis", "https://x.example", map[string]string{"sub": "x"}), "provider must be one of")
}

func TestRunPerProvider(t *testing.T) {
	bk := Run(ProviderBuildkite, "https://agent.buildkite.com", map[string]string{
		"organization_slug": "acme", "pipeline_slug": "fw", "build_number": "42", "build_branch": "main", "build_commit": "0123456789abcdef0123456789abcdef01234567",
	})
	if bk.Ref != "refs/heads/main" || bk.RunURL != "https://buildkite.com/acme/fw/builds/42" || bk.Commit == "" || len(bk.Attested) != 3 {
		t.Errorf("buildkite: %+v", bk)
	}
	if tag := Run(ProviderBuildkite, "", map[string]string{"build_tag": "v1.2.0", "build_branch": "main"}); tag.Ref != "refs/tags/v1.2.0" {
		t.Errorf("buildkite tag: %+v", tag)
	}
	bb := Run(ProviderBitbucket, "", map[string]string{"branchName": "release/1.4"})
	if bb.Ref != "refs/heads/release/1.4" || bb.Commit != "" || len(bb.Attested) != 1 || bb.Attested[0] != "ref" {
		t.Errorf("bitbucket: %+v", bb)
	}
	if cc := Run(ProviderCircleCI, "", map[string]string{"oidc.circleci.com/checkout-ref": "refs/heads/main"}); cc.Ref != "refs/heads/main" {
		t.Errorf("circleci: %+v", cc)
	}
	jk := Run(ProviderJenkins, "", map[string]string{"git_commit": "abcdef1", "git_branch": "origin/main", "build_url": "https://jenkins.example/job/fw/7/"})
	if jk.Commit != "abcdef1" || jk.Ref != "refs/heads/main" || jk.RunURL == "" {
		t.Errorf("jenkins: %+v", jk)
	}
	if bad := Run(ProviderJenkins, "", map[string]string{"commit": "not hex!", "build_url": "javascript:alert(1)"}); bad.Commit != "" || bad.RunURL != "" {
		t.Errorf("unsafe values kept: %+v", bad)
	}
	if az := Run(ProviderAzureDevOps, "", map[string]string{"sub": "sc://a/b/c"}); len(az.Attested) != 0 {
		t.Errorf("azure attests nothing: %+v", az)
	}
}
