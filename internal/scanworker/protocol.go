// Package scanworker lets scans run in separate worker processes.
//
// The server (Board) keeps the scan queue, artifact storage, keys, policies
// and results. Workers (package agent) connect to it on a port of its own,
// take jobs, read the job's files, run the scanner programs in a sandbox and
// send the findings back. A worker holds no database password, encryption key
// or storage access, and is told no tenant, user or artifact ID.
//
// Files that may not leave their storage zone go only to workers that present
// a token from SCAN_WORKER_ZONE_TOKEN.
//
//	POST /worker/v1/hello              worker token   what the worker has installed; every 15 s
//	POST /worker/v1/claim              worker token   waits for a job; 204 when there is none
//	GET  /worker/v1/jobs/{id}/files/n  job token      a file of the job
//	POST /worker/v1/jobs/{id}/renew    job token      keeps the job; 410 when it is no longer wanted
//	POST /worker/v1/jobs/{id}/result   job token      ends the job
//	POST /worker/v1/jobs/{id}/release  job token      gives it back, when the worker stops
package scanworker

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/scanner"
)

// Protocol is raised when old workers and new servers no longer understand
// each other.
const Protocol = 1

// HelloEvery is how often a worker reports.
const HelloEvery = 15 * time.Second

const (
	minTokenLength = 32
	maxHelloBytes  = 1 << 20
	maxResultBytes = 64 << 20
)

// Isolation levels a worker reports.
const (
	IsolationSandbox  = "sandbox"  // files, system calls and network limited
	IsolationDegraded = "degraded" // files not limited: the kernel has no Landlock
)

// Hello is a worker's report.
type Hello struct {
	Protocol  int                   `json:"protocol"`
	WorkerID  string                `json:"worker_id"`
	Ready     bool                  `json:"ready"` // false while it first downloads vulnerability data
	Slots     int                   `json:"slots"`
	Isolation string                `json:"isolation"`
	Status    *scanner.WorkerStatus `json:"status"`
	// Limits: the worker obeys Job.Limits. Older ones do not know them.
	Limits bool `json:"limits"`
}

// ClaimRequest asks for a job.
type ClaimRequest struct {
	WorkerID string `json:"worker_id"`
	WaitMS   int64  `json:"wait_ms"`
}

// Offer is a job given to a worker. Times are durations, so that clocks need
// not agree.
type Offer struct {
	ID        string       `json:"id"`
	Token     string       `json:"token"`
	Job       *scanner.Job `json:"job"`
	Files     []File       `json:"files"`
	TimeoutMS int64        `json:"timeout_ms"`
	RenewMS   int64        `json:"renew_ms"`
}

// File is a file of a job.
type File struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

var errNoToken = errors.New("set SCAN_WORKER_TOKEN or SCAN_WORKER_TOKEN_FILE, for example to the output of: openssl rand -hex 32")

// TokensFromEnv reads SCAN_WORKER_TOKEN, or the lines of the file
// SCAN_WORKER_TOKEN_FILE. The server accepts every token and a worker uses the
// first, so a token can be replaced without an interruption.
func TokensFromEnv() ([]string, error) {
	tokens, err := tokensFrom("SCAN_WORKER_TOKEN")
	if err == nil && len(tokens) == 0 {
		err = errNoToken
	}
	return tokens, err
}

// serverTokens reads the tokens that a server accepts. Workers that present
// one of trusted also get files that may not leave their storage zone.
func serverTokens() (tokens, trusted []string, err error) {
	if tokens, err = tokensFrom("SCAN_WORKER_TOKEN"); err != nil {
		return nil, nil, err
	}
	if trusted, err = tokensFrom("SCAN_WORKER_ZONE_TOKEN"); err != nil {
		return nil, nil, err
	}
	if len(tokens)+len(trusted) == 0 {
		return nil, nil, errNoToken
	}
	for _, t := range trusted {
		if slices.Contains(tokens, t) {
			return nil, nil, errors.New("SCAN_WORKER_ZONE_TOKEN and SCAN_WORKER_TOKEN have a token in common: every worker would be trusted with files that may not leave their storage zone. If that is what you want, set SCAN_WORKER_ZONE_TOKEN only")
		}
	}
	return tokens, trusted, nil
}

func tokensFrom(name string) ([]string, error) {
	raw := os.Getenv(name)
	if path := strings.TrimSpace(os.Getenv(name + "_FILE")); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s_FILE: %w", name, err)
		}
		raw = string(data)
	}
	tokens := strings.Fields(raw)
	for _, t := range tokens {
		if len(t) < minTokenLength {
			return nil, fmt.Errorf("%s: a token has fewer than %d characters", name, minTokenLength)
		}
	}
	return tokens, nil
}
