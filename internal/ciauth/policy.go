// Package ciauth lets CI systems sign in with their own OIDC identity token
// instead of a long-lived API key ("trusted publishing").
//
// A tenant administrator adds a CI trust policy: an issuer (GitHub Actions,
// GitLab CI or any OIDC issuer), the audience the token must carry, and claim
// rules that pin the repository, branch or workflow allowed to sign in. Each
// policy has its own service account, whose role decides what the CI may do.
//
// A CI job posts its identity token to /api/v1/ci/token. If the token's
// signature, issuer, audience and claims match an enabled policy, SecureStor
// answers with a short-lived token for the policy's service account. The
// token carries the CI identity, so builds reported with it are "verified":
// their commit, branch and run come from the CI system, not from the caller.
package ciauth

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Providers.
const (
	ProviderGitHub      = "github"
	ProviderGitLab      = "gitlab"
	ProviderBitbucket   = "bitbucket"
	ProviderAzureDevOps = "azure_devops"
	ProviderJenkins     = "jenkins"
	ProviderCircleCI    = "circleci"
	ProviderBuildkite   = "buildkite"
	ProviderGeneric     = "generic"
)

// Providers lists every provider, for messages.
var Providers = []string{ProviderGitHub, ProviderGitLab, ProviderBitbucket, ProviderAzureDevOps,
	ProviderJenkins, ProviderCircleCI, ProviderBuildkite, ProviderGeneric}

// Default issuers of the hosted CI services whose issuer is the same for
// every customer. The others have one issuer per workspace, organization or
// server, which the policy must give.
var defaultIssuers = map[string]string{
	ProviderGitHub:    "https://token.actions.githubusercontent.com",
	ProviderGitLab:    "https://gitlab.com",
	ProviderBuildkite: "https://agent.buildkite.com",
}

// issuerShapes are what a provider's issuer looks like, when it is known,
// with an example for the error message. Self-hosted GitLab, GitHub
// Enterprise Server and Jenkins can be anywhere.
var issuerShapes = map[string]struct {
	re      *regexp.Regexp
	example string
}{
	ProviderBitbucket: {regexp.MustCompile(`^https://api\.bitbucket\.org/2\.0/workspaces/[^/]+/pipelines-config/identity/oidc$`),
		"https://api.bitbucket.org/2.0/workspaces/WORKSPACE/pipelines-config/identity/oidc"},
	ProviderCircleCI: {regexp.MustCompile(`^https://oidc\.circleci\.com/org/[0-9a-fA-F-]{36}$`),
		"https://oidc.circleci.com/org/ORGANIZATION_ID"},
	ProviderBuildkite: {regexp.MustCompile(`^https://agent\.buildkite\.com$`), "https://agent.buildkite.com"},
	ProviderAzureDevOps: {regexp.MustCompile(`^https://(vstoken\.dev\.azure\.com/[0-9a-fA-F-]{36}|login\.microsoftonline\.com/[0-9a-fA-F-]{36}/v2\.0)$`),
		"https://vstoken.dev.azure.com/ORGANIZATION_ID"},
}

// identityClaims are the claims a policy must pin, per provider, so that it
// cannot accept every repository on a shared CI service: one claim of each
// group, to a value that does not start with '*'. Where the issuer is per
// workspace or organization (Bitbucket, CircleCI, Azure DevOps) the issuer
// already limits the tenant's own CI; Buildkite shares one issuer between
// all organizations, so both the organization and the pipeline are pinned.
var identityClaims = map[string][][]string{
	ProviderGitHub:      {{"repository", "repository_id", "repository_owner", "repository_owner_id"}},
	ProviderGitLab:      {{"project_path", "project_id", "namespace_path", "namespace_id"}},
	ProviderBitbucket:   {{"repositoryUuid", "sub"}},
	ProviderAzureDevOps: {{"sub"}},
	ProviderJenkins:     {{"sub"}},
	ProviderCircleCI:    {{"oidc.circleci.com/project-id", "oidc.circleci.com/vcs-origin", "oidc.circleci.com/checkout-source"}},
	ProviderBuildkite:   {{"organization_id", "organization_slug"}, {"pipeline_id", "pipeline_slug"}},
	ProviderGeneric:     {{"sub"}},
}

// Roles a CI service account may have. Tenant administration stays with people.
var ciRoles = map[string]bool{"developer": true, "artifact_admin": true, "security_admin": true, "viewer": true}

// Token lifetimes, in seconds.
const (
	DefaultTokenTTL = 900
	MinTokenTTL     = 60
	MaxTokenTTL     = 3600
)

const maxRules = 20

// ErrInvalid wraps input errors (answer 400).
var ErrInvalid = errors.New("invalid CI trust policy")

// Policy is a CI trust policy.
type Policy struct {
	ID              uuid.UUID         `json:"id"`
	Name            string            `json:"name"`
	Provider        string            `json:"provider"`
	Issuer          string            `json:"issuer"`
	Audience        string            `json:"audience"`
	ClaimRules      map[string]string `json:"claim_rules"`
	Role            string            `json:"role"`
	ServiceUserID   uuid.UUID         `json:"service_user_id"`
	ServiceUsername string            `json:"service_username"`
	TokenTTLSeconds int               `json:"token_ttl_seconds"`
	Enabled         bool              `json:"enabled"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
	LastUsedAt      *time.Time        `json:"last_used_at,omitempty"`
}

// PolicyInput is a policy to create or replace.
type PolicyInput struct {
	Name            string            `json:"name"`
	Provider        string            `json:"provider"`
	Issuer          string            `json:"issuer"`
	Audience        string            `json:"audience"`
	ClaimRules      map[string]string `json:"claim_rules"`
	Role            string            `json:"role"`
	TokenTTLSeconds int               `json:"token_ttl_seconds"`
	Enabled         *bool             `json:"enabled"`
}

var (
	namePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}$`)
	claimPattern = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,64}$`)
)

// reservedClaims are checked by the verifier itself.
var reservedClaims = map[string]bool{"iss": true, "aud": true, "exp": true, "iat": true, "nbf": true, "jti": true}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Normalize validates the input and fills in defaults.
func Normalize(in PolicyInput) (PolicyInput, error) {
	in.Name = strings.ToLower(strings.TrimSpace(in.Name))
	if !namePattern.MatchString(in.Name) {
		return in, invalid("name must be 1 to 100 lower-case letters, digits, '.', '_' or '-', starting with a letter or digit")
	}
	in.Provider = strings.ToLower(strings.TrimSpace(in.Provider))
	if _, ok := identityClaims[in.Provider]; !ok {
		return in, invalid("provider must be one of %s", strings.Join(Providers, ", "))
	}
	in.Issuer = strings.TrimRight(strings.TrimSpace(in.Issuer), "/")
	if in.Issuer == "" {
		in.Issuer = defaultIssuers[in.Provider]
	}
	if in.Issuer == "" {
		if shape, ok := issuerShapes[in.Provider]; ok {
			return in, invalid("issuer is required, for example %s", shape.example)
		}
		return in, invalid("issuer is required: the https URL that issues your CI's identity tokens")
	}
	if err := checkIssuer(in.Issuer); err != nil {
		return in, err
	}
	if shape, ok := issuerShapes[in.Provider]; ok && !shape.re.MatchString(in.Issuer) {
		return in, invalid("issuer must look like %s", shape.example)
	}
	in.Audience = strings.TrimSpace(in.Audience)
	if in.Audience == "" || utf8.RuneCountInString(in.Audience) > 255 || strings.ContainsAny(in.Audience, " \t\r\n") {
		return in, invalid("audience must be 1 to 255 characters without spaces")
	}
	rules, err := normalizeRules(in.Provider, in.ClaimRules)
	if err != nil {
		return in, err
	}
	in.ClaimRules = rules
	in.Role = strings.ToLower(strings.TrimSpace(in.Role))
	if in.Role == "" {
		in.Role = "developer"
	}
	if !ciRoles[in.Role] {
		return in, invalid("role must be developer, artifact_admin, security_admin or viewer")
	}
	if in.TokenTTLSeconds == 0 {
		in.TokenTTLSeconds = DefaultTokenTTL
	}
	if in.TokenTTLSeconds < MinTokenTTL || in.TokenTTLSeconds > MaxTokenTTL {
		return in, invalid("token_ttl_seconds must be between %d and %d", MinTokenTTL, MaxTokenTTL)
	}
	if in.Enabled == nil {
		t := true
		in.Enabled = &t
	}
	return in, nil
}

func checkIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return invalid("issuer must be an https URL without query, fragment or credentials")
	}
	if len(issuer) > 500 {
		return invalid("issuer is too long")
	}
	return nil
}

func normalizeRules(provider string, rules map[string]string) (map[string]string, error) {
	if len(rules) == 0 {
		return nil, invalid("claim_rules must name at least one claim, for example %q", identityClaims[provider][0][0])
	}
	if len(rules) > maxRules {
		return nil, invalid("at most %d claim rules", maxRules)
	}
	out := make(map[string]string, len(rules))
	for k, v := range rules {
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !claimPattern.MatchString(k) {
			return nil, invalid("claim name %q is not valid", k)
		}
		if reservedClaims[k] {
			return nil, invalid("claim %q is checked by SecureStor itself; set issuer or audience instead", k)
		}
		if v == "" || utf8.RuneCountInString(v) > 500 {
			return nil, invalid("the pattern for %q must be 1 to 500 characters", k)
		}
		out[k] = v
	}
	for _, group := range identityClaims[provider] {
		pinned := false
		for _, k := range group {
			if v, ok := out[k]; ok && !strings.HasPrefix(v, "*") {
				pinned = true
				break
			}
		}
		if !pinned {
			return nil, invalid("claim_rules must pin %s to a value that does not start with '*', so that only your own pipelines can sign in",
				strings.Join(group, " or "))
		}
	}
	return out, nil
}

// Glob reports whether value matches pattern, where '*' matches any run of
// characters (including '/') and everything else matches itself.
func Glob(pattern, value string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == value
	}
	if !strings.HasPrefix(value, parts[0]) {
		return false
	}
	value = value[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(value, p)
		if i < 0 {
			return false
		}
		value = value[i+len(p):]
	}
	return strings.HasSuffix(value, last)
}

// ClaimString renders a scalar claim for matching; ok is false for objects
// and lists, which rules cannot match.
func ClaimString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case int:
		return strconv.Itoa(x), true
	}
	return "", false
}

// Matches reports whether every rule matches the token's claims.
func Matches(rules map[string]string, claims map[string]any) bool {
	if len(rules) == 0 {
		return false
	}
	for k, pattern := range rules {
		s, ok := ClaimString(claims[k])
		if !ok || !Glob(pattern, s) {
			return false
		}
	}
	return true
}

// keptClaims returns the scalar claims worth keeping with an exchange, bounded.
func keptClaims(claims map[string]any) map[string]string {
	keys := make([]string, 0, len(claims))
	for k := range claims {
		if k != "exp" && k != "iat" && k != "nbf" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := map[string]string{}
	for _, k := range keys {
		if len(out) >= 60 || len(k) > 64 {
			continue
		}
		if s, ok := ClaimString(claims[k]); ok {
			if len(s) > 500 {
				s = s[:500]
			}
			out[k] = s
		}
	}
	return out
}

// RunDetails are the facts about a CI run that builds record. Attested
// lists the fields the identity token itself carried; the others, if a
// build has them, are as the pipeline stated them.
type RunDetails struct {
	Commit   string
	Ref      string
	RunURL   string
	Attested []string
}

// Run reads the commit, ref and run link from the claims each CI system puts
// in its identity tokens. Where a system's token does not carry one (Azure
// DevOps carries none, Bitbucket and CircleCI no commit), it stays empty.
func Run(provider, issuer string, claims map[string]string) RunDetails {
	var d RunDetails
	switch provider {
	case ProviderBitbucket:
		d.Ref = refOf(claims["branchName"], "branch")
	case ProviderCircleCI:
		d.Ref = firstOf(claims["oidc.circleci.com/vcs-ref"], claims["oidc.circleci.com/checkout-ref"])
	case ProviderBuildkite:
		d.Commit = claims["build_commit"]
		if t := claims["build_tag"]; t != "" {
			d.Ref = refOf(t, "tag")
		} else {
			d.Ref = refOf(claims["build_branch"], "branch")
		}
		if org, pipe, n := claims["organization_slug"], claims["pipeline_slug"], claims["build_number"]; org != "" && pipe != "" && n != "" {
			d.RunURL = "https://buildkite.com/" + url.PathEscape(org) + "/" + url.PathEscape(pipe) + "/builds/" + url.PathEscape(n)
		}
	case ProviderJenkins, ProviderGeneric:
		// Jenkins claims are templates the Jenkins admin chose; these names
		// are the ones the setup guide suggests.
		d.Commit = firstOf(claims["commit"], claims["git_commit"], claims["sha"])
		d.Ref = refOf(firstOf(claims["ref"], claims["branch"], claims["git_branch"]), "branch")
		d.RunURL = firstOf(claims["build_url"], claims["run_url"])
	case ProviderAzureDevOps:
		// The token names the service connection only.
	default: // GitHub and GitLab, recognised by their claims
		d = githubGitLabRun(issuer, claims)
	}
	if !isHex(d.Commit) {
		d.Commit = ""
	}
	if u, err := url.Parse(d.RunURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		d.RunURL = ""
	}
	for _, f := range []struct{ name, v string }{{"commit", d.Commit}, {"ref", d.Ref}, {"run_url", d.RunURL}} {
		if f.v != "" {
			d.Attested = append(d.Attested, f.name)
		}
	}
	return d
}

func githubGitLabRun(issuer string, claims map[string]string) RunDetails {
	d := RunDetails{Commit: claims["sha"], Ref: claims["ref"]}
	switch {
	case claims["repository"] != "" && claims["run_id"] != "":
		// GitHub, or GitHub Enterprise Server (issuer https://HOST/_services/token)
		host := "https://github.com"
		if u, err := url.Parse(issuer); err == nil && u.Host != "token.actions.githubusercontent.com" && u.Host != "" {
			host = "https://" + u.Host
		}
		d.RunURL = host + "/" + claims["repository"] + "/actions/runs/" + claims["run_id"]
		if a := claims["run_attempt"]; a != "" && a != "1" {
			d.RunURL += "/attempts/" + a
		}
	case claims["project_path"] != "" && claims["pipeline_id"] != "":
		d.RunURL = strings.TrimRight(issuer, "/") + "/" + claims["project_path"] + "/-/pipelines/" + claims["pipeline_id"]
	}
	if d.Ref != "" && !strings.HasPrefix(d.Ref, "refs/") && (claims["ref_type"] == "branch" || claims["ref_type"] == "tag") {
		d.Ref = refOf(d.Ref, claims["ref_type"]) // GitLab sends the bare name
	}
	return d
}

// refOf turns a bare branch or tag name into a full ref.
func refOf(name, kind string) string {
	switch {
	case name == "" || strings.HasPrefix(name, "refs/"):
		return name
	case kind == "tag":
		return "refs/tags/" + name
	default:
		return "refs/heads/" + strings.TrimPrefix(name, "origin/")
	}
}

func firstOf(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func isHex(s string) bool {
	if len(s) < 7 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}
