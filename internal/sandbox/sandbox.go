// Package sandbox runs a program with less access than the process that
// starts it: only the listed files, no new privileges, and optionally no
// network. It uses Landlock and seccomp, which need neither root nor extra
// container capabilities.
//
// Linux applies both to the calling thread and to what it executes, so a
// restricted program is started through a helper: the process starts itself
// with the arguments from Wrap, and Main applies the policy and then replaces
// itself with the program. Restrictions are inherited and cannot be lifted, so
// a sandboxed program can start others with a stricter policy of their own.
package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// Policy says what a program may do.
type Policy struct {
	// Files limits file access to Read, Write and a few device files. Without
	// it, the limits already in force stay.
	Files bool     `json:"files,omitempty"`
	Read  []string `json:"read,omitempty"`  // files and directories to read and execute
	Write []string `json:"write,omitempty"` // files and directories to read, execute and change
	List  []string `json:"list,omitempty"`  // directories whose names, not contents, may be seen
	// NoNetwork refuses every socket except local (Unix) ones.
	NoNetwork bool `json:"no_network,omitempty"`
	// Reaper makes the program the parent of orphans among its descendants, so
	// it can end them all.
	Reaper bool `json:"reaper,omitempty"`
	// OOMScore makes the kernel end this program before others when memory runs
	// out (0 to 1000).
	OOMScore int `json:"oom_score,omitempty"`
	// MaxFileBytes limits the size of a file the program writes (0: no limit).
	MaxFileBytes uint64 `json:"max_file_bytes,omitempty"`
}

// Command is the first argument that makes the program act as the helper.
const Command = "sandbox-exec"

// Wrap returns the arguments, after the program's own path, that run argv under p.
// argv[0] must be a path.
func Wrap(p Policy, argv []string) ([]string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return append([]string{Command, string(raw), "--"}, argv...), nil
}

// Main handles the arguments after Command. It returns only on failure.
func Main(args []string) error {
	if len(args) < 3 || args[1] != "--" {
		return errors.New("usage: " + Command + " <policy> -- <program> [arguments]")
	}
	var p Policy
	if err := json.Unmarshal([]byte(args[0]), &p); err != nil {
		return fmt.Errorf("sandbox policy: %w", err)
	}
	bin, err := exec.LookPath(args[2])
	if err != nil {
		return err
	}
	return run(p, bin, args[2:], os.Environ())
}

// SystemPaths are where programs and their libraries live in an image. They
// leave out /run, where secrets are mounted, and every data directory.
func SystemPaths() []string {
	return []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/etc", "/proc", "/sys"}
}
