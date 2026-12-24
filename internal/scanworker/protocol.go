// Package scanworker lets scans run in separate worker processes.
//
// The server (Board) keeps the scan queue, artifact storage, keys, policies
// and results. Workers (package agent) connect to it on a port of its own,
// take jobs, read the job's files, run the scanner programs in a sandbox and
// send the findings back. A worker holds no database password, encryption key
// or storage access, and is told no tenant, user or artifact ID.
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

// TokensFromEnv reads SCAN_WORKER_TOKEN, or the lines of the file
// SCAN_WORKER_TOKEN_FILE. The server accepts every token and a worker uses the
// first, so a token can be replaced without an interruption.
func TokensFromEnv() ([]string, error) {
	raw := os.Getenv("SCAN_WORKER_TOKEN")
	if path := strings.TrimSpace(os.Getenv("SCAN_WORKER_TOKEN_FILE")); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("SCAN_WORKER_TOKEN_FILE: %w", err)
		}
		raw = string(data)
	}
	tokens := strings.Fields(raw)
	if len(tokens) == 0 {
		return nil, errors.New("set SCAN_WORKER_TOKEN or SCAN_WORKER_TOKEN_FILE, for example to the output of: openssl rand -hex 32")
	}
	for _, t := range tokens {
		if len(t) < minTokenLength {
			return nil, fmt.Errorf("a scan worker token has fewer than %d characters", minTokenLength)
		}
	}
	return tokens, nil
}
