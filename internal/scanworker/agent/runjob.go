//go:build unix

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/toolenv"
)

// jobSpec is what the supervisor tells a job's process, on its standard input.
type jobSpec struct {
	Job     *scanner.Job         `json:"job"`
	Files   []string             `json:"files"`
	Input   string               `json:"input"` // folder of the files
	Tmp     string               `json:"tmp"`
	Read    []string             `json:"read"`
	Limit   bool                 `json:"limit_files"`
	Timeout time.Duration        `json:"timeout"`
	Grype   scanner.GrypeDBState `json:"grype"`
	Clamd   bool                 `json:"clamd"` // clamdFD is open
}

const (
	resultFD = 3
	clamdFD  = 4
)

// RunJob is the process of one job. It writes the result to file descriptor 3
// and then waits for the supervisor to end it, together with whatever a
// scanner left running.
func RunJob() error {
	syscall.CloseOnExec(resultFD) // scanners must not write the result
	if err := toolenv.ProtectProcess(); err != nil {
		return err
	}
	var spec jobSpec
	if err := json.NewDecoder(os.Stdin).Decode(&spec); err != nil {
		return fmt.Errorf("read the job: %w", err)
	}
	confineTools(spec.Limit, spec.Read, spec.Input, spec.Tmp, spec.Job.Limits)
	scanner.UseGrypeDB(spec.Grype)
	if spec.Clamd {
		syscall.CloseOnExec(clamdFD) // for this process only, not the scanners
		scanner.UsePrivateClamd(os.NewFile(clamdFD, "clamd"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), spec.Timeout)
	defer cancel()
	res := scanner.RunJob(ctx, scanner.NewScannerManager(), spec.Job, spec.Files)

	out := os.NewFile(resultFD, "result")
	if err := json.NewEncoder(out).Encode(res); err != nil {
		return fmt.Errorf("send the result: %w", err)
	}
	if err := out.Close(); err != nil {
		return err
	}
	time.Sleep(time.Minute) // ended by the supervisor long before
	return nil
}
