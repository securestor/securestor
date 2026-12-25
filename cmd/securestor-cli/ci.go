package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// CI sign-in (trusted publishing). In a CI job that can issue OIDC identity
// tokens, the CLI trades the job's token for a short-lived SecureStor token,
// so pipelines need no stored API key:
//
//	GitHub Actions: permissions: id-token: write  (the CLI requests the token)
//	GitLab CI:      id_tokens: SECURESTOR_ID_TOKEN: aud: securestor
//	other CI:       put the identity token in SECURESTOR_ID_TOKEN
//
// The SecureStor token is cached for the job (see ciState), so later
// commands in the job reuse it; an API key, when set, always wins.

// ciState is what the CLI keeps between commands of one CI job.
type ciState struct {
	Token     string    `json:"token,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	Policy    string    `json:"policy,omitempty"`
	Username  string    `json:"username,omitempty"`
	BuildID   string    `json:"build_id,omitempty"`
}

var ciNow = time.Now

// ciStatePath names the state file of this job: the job's identity is in the
// name, so a later job on the same runner never picks it up.
func ciStatePath() string {
	dir := os.Getenv("SECURESTOR_STATE_DIR")
	if dir == "" {
		dir = os.Getenv("RUNNER_TEMP") // GitHub Actions: removed after the job
	}
	if dir == "" {
		dir = os.TempDir()
	}
	h := sha256.New()
	for _, k := range []string{"GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB", "CI_JOB_ID", "BUILD_TAG",
		"BITBUCKET_STEP_UUID", "SYSTEM_JOBID", "CIRCLE_WORKFLOW_JOB_ID", "BUILDKITE_JOB_ID"} {
		fmt.Fprintf(h, "%s=%s\n", k, os.Getenv(k))
	}
	fmt.Fprintf(h, "%s\n%s\n", globals.server, globals.tenant)
	return filepath.Join(dir, "securestor-cli-"+hex.EncodeToString(h.Sum(nil))[:16]+".json")
}

func loadCIState() ciState {
	var s ciState
	if b, err := os.ReadFile(ciStatePath()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func saveCIState(s ciState) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	p := ciStatePath()
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ciIdentityAvailable says whether this job can get an OIDC identity token.
func ciIdentityAvailable() bool {
	switch {
	case os.Getenv("SECURESTOR_ID_TOKEN") != "",
		os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL") != "" && os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN") != "",
		os.Getenv("BITBUCKET_STEP_OIDC_TOKEN") != "",
		os.Getenv("CIRCLE_OIDC_TOKEN_V2") != "" || os.Getenv("CIRCLE_OIDC_TOKEN") != "",
		os.Getenv("BUILDKITE") == "true" && os.Getenv("BUILDKITE_AGENT_ACCESS_TOKEN") != "",
		azureOIDCConfigured():
		return true
	}
	return false
}

func azureOIDCConfigured() bool {
	return os.Getenv("SYSTEM_OIDCREQUESTURI") != "" && os.Getenv("SYSTEM_ACCESSTOKEN") != "" &&
		os.Getenv("SECURESTOR_SERVICE_CONNECTION_ID") != ""
}

// runTool runs a CI system's own command line tool; tests replace it.
var runTool = func(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}

const noIdentityHelp = `no CI identity token. Per CI system:
  GitHub Actions:   permissions: id-token: write
  GitLab CI:        id_tokens: SECURESTOR_ID_TOKEN: aud: %[1]s
  Bitbucket:        oidc: true on the step (custom audience: oidc: audiences: [%[1]s])
  Azure DevOps:     set SECURESTOR_SERVICE_CONNECTION_ID and map SYSTEM_ACCESSTOKEN: $(System.AccessToken)
  CircleCI:         run the job with a context (CIRCLE_OIDC_TOKEN_V2)
  Buildkite:        runs on a Buildkite agent (buildkite-agent oidc request-token)
  Jenkins:          withCredentials([string(credentialsId: 'securestor-id-token', variable: 'SECURESTOR_ID_TOKEN')])`

// ciIdentityToken gets the job's OIDC identity token from whichever CI
// system runs the job.
func ciIdentityToken(audience string) (string, error) {
	if t := strings.TrimSpace(os.Getenv("SECURESTOR_ID_TOKEN")); t != "" { // GitLab, Jenkins, any system
		return t, nil
	}
	if os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL") != "" && os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN") != "" {
		return githubIdentityToken(audience)
	}
	if t := strings.TrimSpace(os.Getenv("BITBUCKET_STEP_OIDC_TOKEN")); t != "" {
		return t, nil
	}
	if azureOIDCConfigured() {
		return azureIdentityToken()
	}
	if os.Getenv("BUILDKITE") == "true" {
		return runTool("buildkite-agent", "oidc", "request-token", "--audience", audience)
	}
	if os.Getenv("CIRCLECI") == "true" {
		// A token for our audience when the circleci tool can issue one;
		// else the job's token, whose audience is the organization ID.
		if t, err := runTool("circleci", "run", "oidc", "get", "--claims", `{"aud":"`+audience+`"}`); err == nil && t != "" {
			return t, nil
		}
		if t := firstNonEmpty(os.Getenv("CIRCLE_OIDC_TOKEN_V2"), os.Getenv("CIRCLE_OIDC_TOKEN")); t != "" {
			return strings.TrimSpace(t), nil
		}
	}
	return "", fmt.Errorf(noIdentityHelp, audience)
}

func githubIdentityToken(audience string) (string, error) {
	u, err := url.Parse(os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"))
	if err != nil {
		return "", fmt.Errorf("ACTIONS_ID_TOKEN_REQUEST_URL: %w", err)
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
	var out struct {
		Value string `json:"value"`
	}
	if err := identityRequest(req, "GitHub", &out); err != nil {
		return "", err
	}
	if out.Value == "" {
		return "", fmt.Errorf("request GitHub identity token: unexpected answer")
	}
	return out.Value, nil
}

// azureIdentityToken asks Azure Pipelines for the job's token of the
// service connection SECURESTOR_SERVICE_CONNECTION_ID.
func azureIdentityToken() (string, error) {
	u, err := url.Parse(os.Getenv("SYSTEM_OIDCREQUESTURI"))
	if err != nil {
		return "", fmt.Errorf("SYSTEM_OIDCREQUESTURI: %w", err)
	}
	q := u.Query()
	q.Set("api-version", "7.1-preview.1")
	q.Set("serviceConnectionId", os.Getenv("SECURESTOR_SERVICE_CONNECTION_ID"))
	u.RawQuery = q.Encode()
	req, err := http.NewRequest(http.MethodPost, u.String(), strings.NewReader("{}"))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+os.Getenv("SYSTEM_ACCESSTOKEN"))
	var out struct {
		OIDCToken string `json:"oidcToken"`
	}
	if err := identityRequest(req, "Azure DevOps", &out); err != nil {
		return "", err
	}
	if out.OIDCToken == "" {
		return "", fmt.Errorf("request Azure DevOps identity token: unexpected answer")
	}
	return out.OIDCToken, nil
}

func identityRequest(req *http.Request, system string, out interface{}) error {
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("request %s identity token: %w", system, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("request %s identity token: HTTP %d", system, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(out); err != nil {
		return fmt.Errorf("request %s identity token: unexpected answer", system)
	}
	return nil
}

// ciLogin trades the job's identity token for a SecureStor token and caches it.
func ciLogin(audience string) (ciState, error) {
	if strings.TrimSpace(globals.tenant) == "" {
		return ciState{}, fmt.Errorf("set --tenant or SECURESTOR_TENANT (slug or ID) to sign in from CI")
	}
	idToken, err := ciIdentityToken(audience)
	if err != nil {
		return ciState{}, err
	}
	// The exchange itself needs no credential.
	c, err := newClient(globals.server, "-", globals.tenant)
	if err != nil {
		return ciState{}, err
	}
	c.apiKey = ""
	body, _ := json.Marshal(map[string]string{"tenant": globals.tenant, "token": idToken})
	var res struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
		Policy    string    `json:"policy"`
		Username  string    `json:"username"`
	}
	if err := c.sendJSON(http.MethodPost, "/ci/token", body, &res); err != nil {
		return ciState{}, fmt.Errorf("CI sign-in: %w", err)
	}
	s := loadCIState()
	s.Token, s.ExpiresAt, s.Policy, s.Username = res.Token, res.ExpiresAt, res.Policy, res.Username
	if err := saveCIState(s); err != nil {
		return s, fmt.Errorf("save CI token: %w", err)
	}
	return s, nil
}

// ciCredential returns a SecureStor token for this CI job: the cached one
// while it has a minute left, else a new one. Empty when the job cannot sign in.
func ciCredential() (string, error) {
	if s := loadCIState(); s.Token != "" && ciNow().Add(time.Minute).Before(s.ExpiresAt) {
		return s.Token, nil
	}
	if !ciIdentityAvailable() {
		return "", nil
	}
	s, err := ciLogin(ciAudience())
	return s.Token, err
}

func ciAudience() string {
	return firstNonEmpty(os.Getenv("SECURESTOR_AUDIENCE"), "securestor")
}

func newCICmd() *cobra.Command {
	ci := &cobra.Command{Use: "ci", Short: "Sign in from a CI job with its OIDC identity token (no API key)"}
	var audience string
	login := &cobra.Command{
		Use:   "login",
		Short: "Trade the job's identity token for a short-lived SecureStor token, cached for the job",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := ciLogin(audience)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Signed in as %s (CI trust policy %s) until %s\n",
				s.Username, s.Policy, s.ExpiresAt.Local().Format(time.RFC3339))
			return nil
		},
	}
	login.Flags().StringVar(&audience, "audience", ciAudience(), "audience the CI trust policy expects (env SECURESTOR_AUDIENCE)")
	ci.AddCommand(login)
	return ci
}

// ---- builds ---------------------------------------------------------------

type buildOut struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Number     string `json:"number"`
	Status     string `json:"status"`
	CIVerified bool   `json:"ci_verified"`
}

// ciRunDefaults reads the commit, ref, run link and run number of this CI
// run from the environment. A CI-verified build ignores them and uses the
// identity token's.
func ciRunDefaults() (commit, ref, runURL, number string) {
	env := os.Getenv
	switch {
	case env("GITHUB_ACTIONS") == "true":
		server := firstNonEmpty(env("GITHUB_SERVER_URL"), "https://github.com")
		if repo, id := env("GITHUB_REPOSITORY"), env("GITHUB_RUN_ID"); repo != "" && id != "" {
			runURL = server + "/" + repo + "/actions/runs/" + id
		}
		return env("GITHUB_SHA"), env("GITHUB_REF"), runURL, env("GITHUB_RUN_NUMBER")
	case env("GITLAB_CI") == "true":
		return env("CI_COMMIT_SHA"), env("CI_COMMIT_REF_NAME"), env("CI_PIPELINE_URL"), env("CI_PIPELINE_IID")
	case env("BITBUCKET_BUILD_NUMBER") != "":
		if origin := env("BITBUCKET_GIT_HTTP_ORIGIN"); origin != "" {
			runURL = origin + "/pipelines/results/" + env("BITBUCKET_BUILD_NUMBER")
		}
		return env("BITBUCKET_COMMIT"), firstNonEmpty(env("BITBUCKET_BRANCH"), env("BITBUCKET_TAG")), runURL, env("BITBUCKET_BUILD_NUMBER")
	case env("TF_BUILD") == "True" || env("TF_BUILD") == "true":
		if base, id := env("SYSTEM_COLLECTIONURI"), env("BUILD_BUILDID"); base != "" && id != "" {
			runURL = strings.TrimSuffix(base, "/") + "/" + url.PathEscape(env("SYSTEM_TEAMPROJECT")) + "/_build/results?buildId=" + id
		}
		return env("BUILD_SOURCEVERSION"), env("BUILD_SOURCEBRANCH"), runURL, firstNonEmpty(env("BUILD_BUILDNUMBER"), env("BUILD_BUILDID"))
	case env("CIRCLECI") == "true":
		return env("CIRCLE_SHA1"), firstNonEmpty(env("CIRCLE_BRANCH"), env("CIRCLE_TAG")), env("CIRCLE_BUILD_URL"),
			firstNonEmpty(env("CIRCLE_PIPELINE_NUMBER"), env("CIRCLE_BUILD_NUM"))
	case env("BUILDKITE") == "true":
		return env("BUILDKITE_COMMIT"), firstNonEmpty(env("BUILDKITE_TAG"), env("BUILDKITE_BRANCH")), env("BUILDKITE_BUILD_URL"), env("BUILDKITE_BUILD_NUMBER")
	}
	// Jenkins, and anything that sets the same variables
	return env("GIT_COMMIT"), env("GIT_BRANCH"), env("BUILD_URL"), env("BUILD_NUMBER")
}

// buildIDOr returns id, or the build this job started (`build start`).
func buildIDOr(id string) (string, error) {
	if id = strings.TrimSpace(id); id != "" && id != "current" {
		return id, nil
	}
	if s := loadCIState(); s.BuildID != "" {
		return s.BuildID, nil
	}
	return "", fmt.Errorf("no build: pass --build ID, or run `build start` earlier in this job")
}

func linkBuild(c *client, buildID string, artifactIDs []string) (int, error) {
	body, _ := json.Marshal(map[string][]string{"artifact_ids": artifactIDs})
	var res struct {
		Added int `json:"added"`
	}
	err := c.sendJSON(http.MethodPost, "/builds/"+url.PathEscape(buildID)+"/artifacts", body, &res)
	return res.Added, err
}

func newBuildCmd() *cobra.Command {
	b := &cobra.Command{Use: "build", Short: "Report a CI build: start it, link its artifacts, finish it"}

	var ver, commit, ref, runURL, lifecycle string
	start := &cobra.Command{
		Use:   "start NAME [NUMBER]",
		Short: "Start a build; prints its ID (NUMBER defaults to the CI run number)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			dCommit, dRef, dURL, dNumber := ciRunDefaults()
			number := dNumber
			if len(args) == 2 {
				number = args[1]
			}
			if number == "" {
				return fmt.Errorf("give the build NUMBER (no CI run number in the environment)")
			}
			c, err := apiClient()
			if err != nil {
				return err
			}
			body, _ := json.Marshal(map[string]string{
				"name": args[0], "number": number, "version": ver, "lifecycle": lifecycle,
				"commit": firstNonEmpty(commit, dCommit), "ref": firstNonEmpty(ref, dRef), "run_url": firstNonEmpty(runURL, dURL),
			})
			var res struct {
				Build buildOut `json:"build"`
			}
			if err := c.sendJSON(http.MethodPost, "/builds", body, &res); err != nil {
				return fmt.Errorf("start build: %w", err)
			}
			s := loadCIState()
			s.BuildID = res.Build.ID
			if err := saveCIState(s); err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not remember the build for later commands: %v\n", err)
			}
			if !res.Build.CIVerified {
				fmt.Fprintln(cmd.ErrOrStderr(), "note: build is not CI verified (signed in with an API key, not the job's identity token)")
			}
			// Starting a number that exists returns that build (a retried CI
			// step). Once finished it takes no more artifacts: say so now,
			// rather than when the upload is refused.
			if res.Build.Status != "" && res.Build.Status != "running" {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: build %s #%s already exists and is %s; it takes no more artifacts. Start a new build number.\n",
					args[0], number, res.Build.Status)
			}
			fmt.Fprintln(cmd.OutOrStdout(), res.Build.ID)
			return nil
		},
	}
	start.Flags().StringVar(&ver, "version", "", "version the build produces")
	start.Flags().StringVar(&commit, "commit", "", "commit SHA (default: from the CI environment)")
	start.Flags().StringVar(&ref, "ref", "", "branch or tag (default: from the CI environment)")
	start.Flags().StringVar(&runURL, "run-url", "", "link to the CI run (default: from the CI environment)")
	start.Flags().StringVar(&lifecycle, "lifecycle", "", "lifecycle the build is promoted through, e.g. firmware")

	var linkTo string
	link := &cobra.Command{
		Use:   "link ARTIFACT_ID...",
		Short: "Link uploaded artifacts to the running build",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := buildIDOr(linkTo)
			if err != nil {
				return err
			}
			c, err := apiClient()
			if err != nil {
				return err
			}
			n, err := linkBuild(c, id, args)
			if err != nil {
				return fmt.Errorf("link artifacts: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "linked %d artifact(s)\n", n)
			return nil
		},
	}
	link.Flags().StringVar(&linkTo, "build", "", "build ID (default: the build this job started)")

	var finishID string
	var passed, failed, skipped int
	finish := &cobra.Command{
		Use:   "finish passed|failed|cancelled",
		Short: "Finish the build with its final status",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := buildIDOr(finishID)
			if err != nil {
				return err
			}
			c, err := apiClient()
			if err != nil {
				return err
			}
			payload := map[string]interface{}{"status": args[0]}
			if cmd.Flags().Changed("tests-passed") || cmd.Flags().Changed("tests-failed") || cmd.Flags().Changed("tests-skipped") {
				payload["tests"] = map[string]int{"passed": passed, "failed": failed, "skipped": skipped}
			}
			body, _ := json.Marshal(payload)
			var res struct {
				Build buildOut `json:"build"`
			}
			if err := c.sendJSON(http.MethodPatch, "/builds/"+url.PathEscape(id), body, &res); err != nil {
				return fmt.Errorf("finish build: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s #%s %s\n", res.Build.Name, res.Build.Number, res.Build.Status)
			return nil
		},
	}
	finish.Flags().StringVar(&finishID, "build", "", "build ID (default: the build this job started)")
	finish.Flags().IntVar(&passed, "tests-passed", 0, "tests passed")
	finish.Flags().IntVar(&failed, "tests-failed", 0, "tests failed")
	finish.Flags().IntVar(&skipped, "tests-skipped", 0, "tests skipped")

	b.AddCommand(start, link, finish, newPromoteCmd(), newPromotionCheckCmd(), newBuildProofCmd())
	return b
}

// ---- promotion --------------------------------------------------------------

type promotionCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type promotionOut struct {
	ID         string           `json:"id"`
	Stage      string           `json:"stage"`
	Status     string           `json:"status"`
	WaitingFor []string         `json:"waiting_for"`
	Checks     []promotionCheck `json:"checks"`
}

func printChecks(w io.Writer, checks []promotionCheck) {
	for _, c := range checks {
		fmt.Fprintf(w, "  %-7s %s", c.Status, c.Name)
		if c.Detail != "" {
			fmt.Fprintf(w, ": %s", c.Detail)
		}
		fmt.Fprintln(w)
	}
}

// waitPoll is how often `build promote --wait` asks again; tests shorten it.
var waitPoll = 15 * time.Second

func newPromoteCmd() *cobra.Command {
	var buildID, reason, key string
	var override bool
	var wait time.Duration
	cmd := &cobra.Command{
		Use:   "promote STAGE",
		Short: "Promote the build to a stage of its lifecycle; exits non-zero unless it entered the stage",
		Long: `Promote the build to a stage of its lifecycle. The stage's gate runs at once:
the build enters the stage, waits (approvals, soak time, checks still running),
or fails. With --wait the command waits for a pending promotion to finish.
An administrator may --override failed checks with a --reason; approvals still apply.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := buildIDOr(buildID)
			if err != nil {
				return err
			}
			c, err := apiClient()
			if err != nil {
				return err
			}
			if key == "" {
				key = "cli:" + id + ":" + args[0] // a retried job asks once
				if override {
					key += ":override"
				}
			}
			body, _ := json.Marshal(map[string]interface{}{"stage": args[0], "reason": reason, "override": override, "idempotency_key": key})
			var res struct {
				Promotion promotionOut `json:"promotion"`
			}
			if err := c.sendJSON(http.MethodPost, "/builds/"+url.PathEscape(id)+"/promote", body, &res); err != nil {
				return fmt.Errorf("promote: %w", err)
			}
			p := res.Promotion
			out := cmd.OutOrStdout()
			for deadline := ciNow().Add(wait); p.Status == "pending" && ciNow().Before(deadline); {
				fmt.Fprintf(cmd.ErrOrStderr(), "waiting for %s...\n", strings.Join(p.WaitingFor, ", "))
				time.Sleep(waitPoll)
				if err := c.getJSON("/promotions/"+url.PathEscape(p.ID), &res); err != nil {
					return fmt.Errorf("promotion %s: %w", p.ID, err)
				}
				p = res.Promotion
			}
			fmt.Fprintf(out, "promotion to %s: %s\n", p.Stage, p.Status)
			printChecks(out, p.Checks)
			switch p.Status {
			case "promoted":
				return nil
			case "pending":
				if wait > 0 {
					return fmt.Errorf("still waiting for %s after %s (promotion %s)", strings.Join(p.WaitingFor, ", "), wait, p.ID)
				}
				fmt.Fprintf(out, "waiting for %s (promotion %s)\n", strings.Join(p.WaitingFor, ", "), p.ID)
				return nil
			}
			return fmt.Errorf("promotion %s", p.Status)
		},
	}
	cmd.Flags().StringVar(&buildID, "build", "", "build ID (default: the build this job started)")
	cmd.Flags().StringVar(&reason, "reason", "", "why (required with --override)")
	cmd.Flags().BoolVar(&override, "override", false, "promote despite failed checks (administrators; approvals still apply)")
	cmd.Flags().DurationVar(&wait, "wait", 0, "wait up to this long for a pending promotion, e.g. 30m")
	cmd.Flags().StringVar(&key, "idempotency-key", "", "repeat requests with the same key return the first promotion")
	return cmd
}

func newPromotionCheckCmd() *cobra.Command {
	var buildID string
	cmd := &cobra.Command{
		Use:   "check STAGE",
		Short: "Show whether the build may enter a stage now, without promoting it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := buildIDOr(buildID)
			if err != nil {
				return err
			}
			c, err := apiClient()
			if err != nil {
				return err
			}
			var res struct {
				Status     string           `json:"status"`
				WaitingFor []string         `json:"waiting_for"`
				Checks     []promotionCheck `json:"checks"`
			}
			if err := c.getJSON("/builds/"+url.PathEscape(id)+"/promotion-check?stage="+url.QueryEscape(args[0]), &res); err != nil {
				return fmt.Errorf("check: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", args[0], res.Status)
			printChecks(cmd.OutOrStdout(), res.Checks)
			if res.Status == "failed" {
				return fmt.Errorf("the build may not enter %s", args[0])
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&buildID, "build", "", "build ID (default: the build this job started)")
	return cmd
}
