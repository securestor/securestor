package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A GitHub Actions job with id-token: write and no API key: the CLI signs in
// once with the job's identity token and reuses the SecureStor token.
func TestCIBuildFlow(t *testing.T) {
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer runner-secret" || r.URL.Query().Get("audience") != "securestor" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"value":"gh-oidc-jwt"}`))
	}))
	defer gh.Close()

	var exchanges int32
	var started map[string]string
	var finished map[string]interface{}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch {
		case r.URL.Path == "/api/v1/ci/token":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if auth != "" || body["tenant"] != "acme" || body["token"] != "gh-oidc-jwt" {
				http.Error(w, `{"error":"bad exchange"}`, http.StatusUnauthorized)
				return
			}
			atomic.AddInt32(&exchanges, 1)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"token": "ss-ci-token", "expires_at": time.Now().Add(15 * time.Minute), "policy": "fw", "username": "ci-fw",
			})
		case auth != "Bearer ss-ci-token":
			http.Error(w, `{"error":"unauthenticated"}`, http.StatusUnauthorized)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/builds":
			_ = json.NewDecoder(r.Body).Decode(&started)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"build":{"id":"b-1","name":"fw","number":"7","status":"running","ci_verified":true}}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/builds/b-1":
			_ = json.NewDecoder(r.Body).Decode(&finished)
			_, _ = w.Write([]byte(`{"build":{"id":"b-1","name":"fw","number":"7","status":"passed","ci_verified":true}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()

	for k, v := range map[string]string{
		"SECURESTOR_STATE_DIR": t.TempDir(), "SECURESTOR_ID_TOKEN": "", "SECURESTOR_API_KEY": "", "SECURESTOR_AUDIENCE": "",
		"ACTIONS_ID_TOKEN_REQUEST_URL": gh.URL + "/token?x=1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "runner-secret",
		"GITHUB_ACTIONS": "true", "GITHUB_RUN_ID": "99", "GITHUB_RUN_NUMBER": "7", "GITHUB_JOB": "build",
		"GITHUB_SHA": "abc1234", "GITHUB_REF": "refs/heads/main", "GITHUB_REPOSITORY": "acme/fw",
	} {
		t.Setenv(k, v)
	}
	ci := func(args ...string) string {
		t.Helper()
		globals.server, globals.apiKey, globals.tenant = "", "", ""
		cmd := newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append([]string{"--server", api.URL, "--tenant", "acme"}, args...))
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return out.String()
	}

	if out := ci("build", "start", "fw", "--version", "1.2.0"); strings.TrimSpace(out) != "b-1" {
		t.Fatalf("start printed %q", out)
	}
	if started["number"] != "7" || started["commit"] != "abc1234" || started["run_url"] != "https://github.com/acme/fw/actions/runs/99" {
		t.Fatalf("start sent %v", started)
	}
	if out := ci("build", "finish", "passed", "--tests-passed", "12"); !strings.Contains(out, "fw #7 passed") {
		t.Fatalf("finish printed %q", out)
	}
	if tests, _ := finished["tests"].(map[string]interface{}); tests["passed"] != float64(12) {
		t.Fatalf("finish sent %v", finished)
	}
	if n := atomic.LoadInt32(&exchanges); n != 1 {
		t.Fatalf("signed in %d times, want once per job", n)
	}

	// Another job on the same runner does not reuse the token or the build.
	t.Setenv("GITHUB_RUN_ID", "100")
	if s := loadCIState(); s.Token != "" || s.BuildID != "" {
		t.Fatalf("state leaked across jobs: %+v", s)
	}
}

// clearCIEnv unsets every CI variable the CLI reads, so the host's CI does
// not leak into a test.
func clearCIEnv(t *testing.T) {
	for _, k := range []string{"SECURESTOR_ID_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
		"BITBUCKET_STEP_OIDC_TOKEN", "CIRCLE_OIDC_TOKEN", "CIRCLE_OIDC_TOKEN_V2", "CIRCLECI", "BUILDKITE",
		"BUILDKITE_AGENT_ACCESS_TOKEN", "SYSTEM_OIDCREQUESTURI", "SYSTEM_ACCESSTOKEN", "SECURESTOR_SERVICE_CONNECTION_ID",
		"GITHUB_ACTIONS", "GITLAB_CI", "BITBUCKET_BUILD_NUMBER", "TF_BUILD"} {
		t.Setenv(k, "")
	}
}

func TestCIIdentityPerProvider(t *testing.T) {
	azure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer system-token" ||
			q.Get("serviceConnectionId") != "sc-1" || q.Get("api-version") != "7.1-preview.1" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"oidcToken":"azure-jwt"}`))
	}))
	defer azure.Close()
	var ran []string
	orig := runTool
	defer func() { runTool = orig }()
	runTool = func(name string, args ...string) (string, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		if name == "buildkite-agent" {
			return "buildkite-jwt", nil
		}
		return "", errFake
	}

	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"bitbucket", map[string]string{"BITBUCKET_STEP_OIDC_TOKEN": "bb-jwt"}, "bb-jwt"},
		{"azure", map[string]string{"SYSTEM_OIDCREQUESTURI": azure.URL + "/oidc", "SYSTEM_ACCESSTOKEN": "system-token", "SECURESTOR_SERVICE_CONNECTION_ID": "sc-1"}, "azure-jwt"},
		{"buildkite", map[string]string{"BUILDKITE": "true", "BUILDKITE_AGENT_ACCESS_TOKEN": "x"}, "buildkite-jwt"},
		{"circleci falls back to the job token", map[string]string{"CIRCLECI": "true", "CIRCLE_OIDC_TOKEN_V2": "circle-jwt"}, "circle-jwt"},
		{"jenkins", map[string]string{"SECURESTOR_ID_TOKEN": "jenkins-jwt", "BUILD_URL": "https://ci/job/1/"}, "jenkins-jwt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearCIEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			if !ciIdentityAvailable() {
				t.Fatal("identity should be available")
			}
			got, err := ciIdentityToken("securestor")
			if err != nil || got != tc.want {
				t.Fatalf("token %q, %v", got, err)
			}
		})
	}
	if len(ran) < 2 || ran[0] != "buildkite-agent oidc request-token --audience securestor" || !strings.HasPrefix(ran[1], "circleci run oidc get") {
		t.Fatalf("ran %v", ran)
	}

	clearCIEnv(t)
	if ciIdentityAvailable() {
		t.Fatal("no CI: no identity")
	}
	if _, err := ciIdentityToken("securestor"); err == nil || !strings.Contains(err.Error(), "Bitbucket") {
		t.Fatalf("help names the CI systems: %v", err)
	}
}

var errFake = &apiError{Status: 0, Message: "not available"}

func TestCIRunDefaultsPerProvider(t *testing.T) {
	for _, tc := range []struct {
		env                         map[string]string
		commit, ref, runURL, number string
	}{
		{map[string]string{"BITBUCKET_BUILD_NUMBER": "42", "BITBUCKET_COMMIT": "abc", "BITBUCKET_BRANCH": "main", "BITBUCKET_GIT_HTTP_ORIGIN": "https://bitbucket.org/acme/fw"},
			"abc", "main", "https://bitbucket.org/acme/fw/pipelines/results/42", "42"},
		{map[string]string{"TF_BUILD": "True", "BUILD_SOURCEVERSION": "def", "BUILD_SOURCEBRANCH": "refs/heads/main", "SYSTEM_COLLECTIONURI": "https://dev.azure.com/acme/", "SYSTEM_TEAMPROJECT": "Fw", "BUILD_BUILDID": "9", "BUILD_BUILDNUMBER": "20261220.1"},
			"def", "refs/heads/main", "https://dev.azure.com/acme/Fw/_build/results?buildId=9", "20261220.1"},
		{map[string]string{"CIRCLECI": "true", "CIRCLE_SHA1": "123", "CIRCLE_BRANCH": "dev", "CIRCLE_BUILD_URL": "https://circleci.com/x", "CIRCLE_PIPELINE_NUMBER": "5"},
			"123", "dev", "https://circleci.com/x", "5"},
		{map[string]string{"BUILDKITE": "true", "BUILDKITE_COMMIT": "456", "BUILDKITE_BRANCH": "main", "BUILDKITE_BUILD_URL": "https://buildkite.com/a/b/builds/3", "BUILDKITE_BUILD_NUMBER": "3"},
			"456", "main", "https://buildkite.com/a/b/builds/3", "3"},
		{map[string]string{"GIT_COMMIT": "789", "GIT_BRANCH": "origin/main", "BUILD_URL": "https://jenkins/job/fw/8/", "BUILD_NUMBER": "8"},
			"789", "origin/main", "https://jenkins/job/fw/8/", "8"},
	} {
		clearCIEnv(t)
		for k, v := range tc.env {
			t.Setenv(k, v)
		}
		c, r, u, n := ciRunDefaults()
		if c != tc.commit || r != tc.ref || u != tc.runURL || n != tc.number {
			t.Errorf("%v: got %q %q %q %q", tc.env, c, r, u, n)
		}
	}
}

func TestBuildPromote(t *testing.T) {
	var polls int32
	var asked map[string]interface{}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/builds/b-1/promote":
			_ = json.NewDecoder(r.Body).Decode(&asked)
			if asked["stage"] == "release" {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"Promotion failed: upstream: not in qa","promotion":{"id":"p-2","stage":"release","status":"failed"}}`))
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"promotion":{"id":"p-1","stage":"qa","status":"pending","waiting_for":["approvals"],"checks":[{"name":"approvals","status":"pending","detail":"0 of 1"}]}}`))
		case r.URL.Path == "/api/v1/promotions/p-1":
			status := "pending"
			if atomic.AddInt32(&polls, 1) >= 2 {
				status = "promoted"
			}
			_, _ = w.Write([]byte(`{"promotion":{"id":"p-1","stage":"qa","status":"` + status + `","checks":[{"name":"approvals","status":"pass","detail":"1 of 1"}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()
	clearCIEnv(t)
	t.Setenv("SECURESTOR_STATE_DIR", t.TempDir())
	orig := waitPoll
	waitPoll = time.Millisecond
	defer func() { waitPoll = orig }()

	run := func(args ...string) (string, error) {
		globals.server, globals.apiKey, globals.tenant = "", "", ""
		cmd := newRootCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append([]string{"--server", api.URL, "--tenant", "acme", "--api-key", "k"}, args...))
		err := cmd.Execute()
		return out.String(), err
	}
	out, err := run("build", "promote", "qa", "--build", "b-1", "--wait", "1m")
	if err != nil || !strings.Contains(out, "promotion to qa: promoted") || !strings.Contains(out, "1 of 1") {
		t.Fatalf("promote --wait: %q %v", out, err)
	}
	if asked["idempotency_key"] != "cli:b-1:qa" {
		t.Fatalf("sent %v", asked)
	}
	if _, err := run("build", "promote", "release", "--build", "b-1"); err == nil || !strings.Contains(err.Error(), "not in qa") {
		t.Fatalf("a failed promotion must fail the job: %v", err)
	}
}

// Starting a build number that already finished returns that build; the CLI
// warns that it takes no more artifacts.
func TestBuildStartWarnsWhenTheBuildFinished(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"build":{"id":"b-1","name":"fw","number":"1","status":"passed","ci_verified":false}}`))
	}))
	defer api.Close()
	t.Setenv("SECURESTOR_STATE_DIR", t.TempDir())
	globals.server, globals.apiKey, globals.tenant = "", "", ""
	cmd := newRootCmd()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"--server", api.URL, "--tenant", "acme", "--api-key", "k:s", "build", "start", "fw", "1"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != "b-1" {
		t.Fatalf("printed %q", out.String())
	}
	if !strings.Contains(errOut.String(), "build fw #1 already exists and is passed; it takes no more artifacts") {
		t.Fatalf("no warning: %q", errOut.String())
	}
}
