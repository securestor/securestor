package scanworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/scanner"
)

const testToken = "0123456789abcdef0123456789abcdef"

type testServer struct {
	*Board
	t   *testing.T
	url string
}

func newTestServer(t *testing.T) *testServer {
	b := NewBoard([]string{testToken, "second-" + testToken}, 300*time.Millisecond)
	srv := httptest.NewServer(b.Handler())
	t.Cleanup(srv.Close)
	return &testServer{Board: b, t: t, url: srv.URL}
}

func (s *testServer) call(method, path, token string, in, out any) int {
	s.t.Helper()
	body, _ := json.Marshal(in)
	req, _ := http.NewRequest(method, s.url+"/worker/v1/"+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if text, ok := out.(*string); ok {
		*text = string(data)
	} else if out != nil && resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(data, out); err != nil {
			s.t.Fatal(err)
		}
	}
	return resp.StatusCode
}

func report(id string, scanners ...string) Hello {
	status := &scanner.WorkerStatus{Malware: true}
	for _, name := range scanners {
		status.Tools = append(status.Tools, scanner.ToolInfo{Name: name, Status: scanner.ToolHealthy})
	}
	return Hello{Protocol: Protocol, WorkerID: id, Ready: true, Slots: 2, Isolation: IsolationSandbox, Status: status}
}

func (s *testServer) connect(h Hello) {
	s.t.Helper()
	if code := s.call("POST", "hello", testToken, h, nil); code != http.StatusNoContent {
		s.t.Fatalf("hello: %d", code)
	}
}

func (s *testServer) claim(id string) *Offer {
	s.t.Helper()
	var offer Offer
	switch code := s.call("POST", "claim", testToken, ClaimRequest{WorkerID: id, WaitMS: 200}, &offer); code {
	case http.StatusOK:
		return &offer
	case http.StatusNoContent:
		return nil
	default:
		s.t.Fatalf("claim: %d", code)
		return nil
	}
}

type runResult struct {
	res *scanner.JobResult
	err error
}

func (s *testServer) start(ctx context.Context, job *scanner.Job, content string) chan runResult {
	s.t.Helper()
	path := filepath.Join(s.t.TempDir(), "artifact-11111111-1111-1111-1111-111111111111-22222222-2222-2222-2222-222222222222.pom")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		s.t.Fatal(err)
	}
	out := make(chan runResult, 1)
	go func() {
		res, err := s.Run(ctx, job, path)
		out <- runResult{res, err}
	}()
	return out
}

func TestJobGoesToAWorkerAndBack(t *testing.T) {
	s := newTestServer(t)
	s.connect(report("w1"))
	done := s.start(context.Background(), &scanner.Job{Kind: scanner.JobMalware}, "content")
	offer := s.claim("w1")
	if offer == nil || offer.Job.Kind != scanner.JobMalware {
		t.Fatalf("offer %+v", offer)
	}
	if raw, _ := json.Marshal(offer); strings.Contains(string(raw), "1111-1111") || offer.Files[0].Name != "artifact.pom" {
		t.Errorf("the offer names the artifact: %s", raw)
	}
	var content string
	if code := s.call("GET", "jobs/"+offer.ID+"/files/0", offer.Token, nil, &content); code != 200 || content != "content" {
		t.Fatalf("file: %d %q", code, content)
	}
	if code := s.call("GET", "jobs/"+offer.ID+"/files/1", offer.Token, nil, nil); code != http.StatusNotFound {
		t.Errorf("a file the job does not have: %d", code)
	}
	if s.claim("w1") != nil {
		t.Error("the job was given out twice")
	}
	if code := s.call("POST", "jobs/"+offer.ID+"/result", offer.Token, scanner.JobResult{Malware: &scanner.MalwareReport{ScannedFiles: 3}}, nil); code != http.StatusNoContent {
		t.Fatalf("result: %d", code)
	}
	if r := <-done; r.err != nil || r.res.Malware.ScannedFiles != 3 {
		t.Fatalf("%+v, %v", r.res, r.err)
	}
	if code := s.call("GET", "jobs/"+offer.ID+"/files/0", offer.Token, nil, nil); code != http.StatusGone {
		t.Errorf("the file is still served after the job: %d", code)
	}
}

func TestTokens(t *testing.T) {
	s := newTestServer(t)
	for _, token := range []string{"", "wrong", testToken[:31]} {
		if code := s.call("POST", "hello", token, report("w1"), nil); code != http.StatusUnauthorized {
			t.Errorf("token %q: %d", token, code)
		}
	}
	if code := s.call("POST", "hello", "second-"+testToken, report("w2"), nil); code != http.StatusNoContent {
		t.Errorf("the second token was refused: %d", code)
	}
	s.connect(report("w1"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.start(ctx, &scanner.Job{Kind: scanner.JobMalware}, "a")
	a := s.claim("w1")
	s.start(ctx, &scanner.Job{Kind: scanner.JobMalware}, "b")
	b := s.claim("w1")
	for name, token := range map[string]string{"another job's": b.Token, "the worker's": testToken, "no": ""} {
		for _, path := range []string{"files/0", "renew", "result", "release"} {
			method := "POST"
			if path == "files/0" {
				method = "GET"
			}
			if code := s.call(method, "jobs/"+a.ID+"/"+path, token, struct{}{}, nil); code != http.StatusGone {
				t.Errorf("%s with %s token: %d", path, name, code)
			}
		}
	}
}

func TestLostWorkerIsReplaced(t *testing.T) {
	s := newTestServer(t)
	s.lease = 50 * time.Millisecond
	s.connect(report("w1"))
	s.connect(report("w2"))
	done := s.start(context.Background(), &scanner.Job{Kind: scanner.JobMalware}, "x")
	first := s.claim("w1")
	var second *Offer
	for deadline := time.Now().Add(5 * time.Second); second == nil && time.Now().Before(deadline); {
		second = s.claim("w2")
	}
	if second == nil {
		t.Fatal("the job was not given to another worker")
	}
	if code := s.call("POST", "jobs/"+first.ID+"/result", first.Token, scanner.JobResult{}, nil); code != http.StatusGone {
		t.Errorf("the lost worker's result was accepted: %d", code)
	}
	if code := s.call("POST", "jobs/"+second.ID+"/result", second.Token, scanner.JobResult{Error: "x"}, nil); code != http.StatusNoContent {
		t.Fatalf("result: %d", code)
	}
	if r := <-done; r.err != nil || r.res.Error != "x" {
		t.Fatalf("%+v, %v", r.res, r.err)
	}
}

// A file that crashes every worker must not go round forever.
func TestJobIsAbandonedAfterThreeWorkers(t *testing.T) {
	s := newTestServer(t)
	s.lease = 10 * time.Millisecond
	s.connect(report("w1"))
	done := s.start(context.Background(), &scanner.Job{Kind: scanner.JobMalware}, "x")
	claims := 0
	for {
		select {
		case r := <-done:
			if r.err == nil || !strings.Contains(r.err.Error(), "stopped 3 times") || claims != 3 {
				t.Fatalf("after %d claims: %v", claims, r.err)
			}
			return
		default:
			if s.claim("w1") != nil {
				claims++
			}
		}
	}
}

func TestReleaseGivesTheJobBack(t *testing.T) {
	s := newTestServer(t)
	s.connect(report("w1"))
	ctx, cancel := context.WithCancel(context.Background())
	done := s.start(ctx, &scanner.Job{Kind: scanner.JobMalware}, "x")
	for range maxJobAttempts + 2 { // stopping workers do not count as crashes
		offer := s.claim("w1")
		if offer == nil {
			t.Fatal("no job")
		}
		if code := s.call("POST", "jobs/"+offer.ID+"/release", offer.Token, struct{}{}, nil); code != http.StatusNoContent {
			t.Fatalf("release: %d", code)
		}
	}
	cancel()
	if r := <-done; !errors.Is(r.err, context.Canceled) {
		t.Fatal(r.err)
	}
	if s.claim("w1") != nil {
		t.Error("a canceled job was given out")
	}
}

func TestNoWorkerIsAnErrorNotAResult(t *testing.T) {
	s := newTestServer(t)
	if err := s.WaitReady(context.Background()); !errors.Is(err, ErrNoWorker) {
		t.Errorf("WaitReady: %v", err)
	}
	starting := report("w1")
	starting.Ready = false
	s.connect(starting)
	if err := s.WaitReady(context.Background()); !errors.Is(err, ErrNoWorker) {
		t.Errorf("WaitReady with a worker that is starting: %v", err)
	}
	r := <-s.start(context.Background(), &scanner.Job{Kind: scanner.JobMalware}, "x")
	if r.res != nil || !errors.Is(r.err, ErrNoWorker) {
		t.Errorf("Run: %+v, %v", r.res, r.err)
	}
	go func() { time.Sleep(50 * time.Millisecond); s.hello(report("w1"), false) }()
	if err := s.WaitReady(context.Background()); err != nil {
		t.Errorf("WaitReady once a worker connects: %v", err)
	}
}

// During an update, old and new workers differ.
func TestJobGoesToAWorkerThatHasItsScanners(t *testing.T) {
	s := newTestServer(t)
	s.connect(report("old", "Trivy"))
	s.connect(report("new", "Trivy", "Checkov"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.start(ctx, &scanner.Job{Kind: scanner.JobScanSteps, Needs: []string{"Trivy", "Checkov"}}, "x")
	time.Sleep(20 * time.Millisecond)
	if s.claim("old") != nil {
		t.Fatal("a worker without Checkov got the job")
	}
	if s.claim("new") == nil {
		t.Fatal("the worker with Checkov did not get the job")
	}
	s.start(ctx, &scanner.Job{Kind: scanner.JobScanAll, Needs: []string{"Trivy", "Installed nowhere"}}, "x")
	time.Sleep(20 * time.Millisecond)
	if s.claim("old") == nil {
		t.Fatal("a scanner no worker has kept the job waiting")
	}
}

func TestOtherProtocolIsRefused(t *testing.T) {
	s := newTestServer(t)
	h := report("w1")
	h.Protocol++
	if code := s.call("POST", "hello", testToken, h, nil); code != http.StatusUpgradeRequired {
		t.Errorf("%d", code)
	}
	for _, h := range []Hello{{Protocol: Protocol, WorkerID: "a b", Slots: 1, Status: &scanner.WorkerStatus{}}, {Protocol: Protocol, WorkerID: "a", Slots: 1}} {
		if code := s.call("POST", "hello", testToken, h, nil); code != http.StatusBadRequest {
			t.Errorf("%+v: %d", h, code)
		}
	}
}

func TestSettings(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(testToken+"\nnew-"+testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		env    map[string]string
		server bool
		fails  bool
	}{
		"default":        {},
		"embedded":       {env: map[string]string{"SCAN_EXECUTION": "embedded"}},
		"unknown mode":   {env: map[string]string{"SCAN_EXECUTION": "remote"}, fails: true},
		"no token":       {env: map[string]string{"SCAN_EXECUTION": "worker"}, fails: true},
		"short token":    {env: map[string]string{"SCAN_EXECUTION": "worker", "SCAN_WORKER_TOKEN": "short"}, fails: true},
		"token":          {env: map[string]string{"SCAN_EXECUTION": "worker", "SCAN_WORKER_TOKEN": testToken}, server: true},
		"token file":     {env: map[string]string{"SCAN_EXECUTION": "worker", "SCAN_WORKER_TOKEN_FILE": file}, server: true},
		"half a TLS key": {env: map[string]string{"SCAN_EXECUTION": "worker", "SCAN_WORKER_TOKEN": testToken, "SCAN_WORKER_TLS_CERT": "x"}, fails: true},
		"bad wait":       {env: map[string]string{"SCAN_EXECUTION": "worker", "SCAN_WORKER_TOKEN": testToken, "SCAN_WORKER_WAIT": "soon"}, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			for _, key := range []string{"SCAN_EXECUTION", "SCAN_WORKER_TOKEN", "SCAN_WORKER_TOKEN_FILE", "SCAN_WORKER_TLS_CERT", "SCAN_WORKER_TLS_KEY", "SCAN_WORKER_WAIT"} {
				t.Setenv(key, c.env[key])
			}
			s, err := FromEnv()
			if (s != nil) != c.server || (err != nil) != c.fails {
				t.Errorf("%v, %v", s, err)
			}
		})
	}
}

const zoneToken = "zone-" + testToken

func (s *testServer) as(token string, h Hello) {
	s.t.Helper()
	if code := s.call("POST", "hello", token, h, nil); code != http.StatusNoContent {
		s.t.Fatalf("hello: %d", code)
	}
}

func (s *testServer) claimAs(token, id string) int {
	s.t.Helper()
	return s.call("POST", "claim", token, ClaimRequest{WorkerID: id, WaitMS: 150}, nil)
}

// A file that may not leave its storage zone goes to workers inside it only.
func TestConfinedFilesGoToTrustedWorkersOnly(t *testing.T) {
	s := newTestServer(t)
	s.Trust([]string{zoneToken})
	current := func(id string) Hello { h := report(id); h.Limits = true; return h }
	s.as(testToken, current("outside"))
	confined := scanner.Limits{Confined: true}
	ctx, cancel := context.WithCancel(scanner.WithLimits(context.Background(), confined))
	defer cancel()
	if err := s.WaitReady(ctx); !errors.Is(err, ErrNoTrustedWorker) {
		t.Errorf("with a worker outside only: %v", err)
	}
	if s.Can(confined, scanner.CapMalware) || !s.Can(scanner.Limits{}, scanner.CapMalware) {
		t.Error("wrong about what the worker outside can do")
	}

	s.as(zoneToken, current("inside"))
	if err := s.WaitReady(ctx); err != nil {
		t.Errorf("with a worker inside: %v", err)
	}
	if !s.Can(confined, scanner.CapMalware) || s.Can(confined, "unknown") {
		t.Error("wrong about what the worker inside can do")
	}
	done := s.start(ctx, &scanner.Job{Kind: scanner.JobMalware, Limits: confined}, "secret")
	for name, got := range map[string]int{
		"a worker outside":                    s.claimAs(testToken, "outside"),
		"a worker outside that uses the name": s.claimAs(testToken, "inside"),
		"somebody without a token":            s.claimAs("wrong", "inside"),
	} {
		if got == http.StatusOK {
			t.Errorf("%s got the file", name)
		}
	}
	// Nor after it reports under that name
	s.as(testToken, current("inside"))
	if s.claimAs(testToken, "inside") == http.StatusOK {
		t.Error("an impostor got the file")
	}
	s.as(zoneToken, current("inside"))
	if got := s.claimAs(zoneToken, "inside"); got != http.StatusOK {
		t.Errorf("the worker inside did not get the file: %d", got)
	}
	cancel()
	<-done
}

func TestConfinedFilesWithoutATrustedToken(t *testing.T) {
	s := newTestServer(t)
	s.connect(report("w1"))
	start := time.Now()
	r := <-s.start(context.Background(), &scanner.Job{Kind: scanner.JobMalware, Limits: scanner.Limits{Confined: true}}, "secret")
	if r.res != nil || !errors.Is(r.err, ErrNoTrustedWorker) || time.Since(start) > 250*time.Millisecond {
		t.Errorf("%+v, %v after %s", r.res, r.err, time.Since(start))
	}
}

// During an update, older workers would ignore the limits.
func TestOldWorkersGetNoLimitedFiles(t *testing.T) {
	s := newTestServer(t)
	s.Trust([]string{zoneToken})
	s.as(zoneToken, report("old"))
	for _, l := range []scanner.Limits{{Confined: true}, {Offline: true}} {
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		done := s.start(ctx, &scanner.Job{Kind: scanner.JobMalware, Limits: l}, "x")
		if s.claimAs(zoneToken, "old") == http.StatusOK {
			t.Errorf("%+v: an old worker got the file", l)
		}
		if r := <-done; r.err == nil {
			t.Errorf("%+v: no error", l)
		}
		cancel()
	}
}

func TestServerTokens(t *testing.T) {
	for _, n := range []string{"SCAN_WORKER_TOKEN", "SCAN_WORKER_TOKEN_FILE", "SCAN_WORKER_ZONE_TOKEN", "SCAN_WORKER_ZONE_TOKEN_FILE"} {
		t.Setenv(n, "")
	}
	if _, _, err := serverTokens(); err == nil {
		t.Error("no token was accepted")
	}
	t.Setenv("SCAN_WORKER_ZONE_TOKEN", zoneToken)
	if tokens, trusted, err := serverTokens(); err != nil || len(tokens) != 0 || len(trusted) != 1 {
		t.Errorf("zone token alone: %v, %v, %v", len(tokens), len(trusted), err)
	}
	t.Setenv("SCAN_WORKER_TOKEN", testToken)
	if tokens, trusted, err := serverTokens(); err != nil || len(tokens) != 1 || len(trusted) != 1 {
		t.Errorf("both: %v, %v, %v", len(tokens), len(trusted), err)
	}
	t.Setenv("SCAN_WORKER_TOKEN", zoneToken)
	if _, _, err := serverTokens(); err == nil {
		t.Error("the same token for both was accepted")
	}
	t.Setenv("SCAN_WORKER_TOKEN", "short")
	if _, _, err := serverTokens(); err == nil {
		t.Error("a short token was accepted")
	}
}
