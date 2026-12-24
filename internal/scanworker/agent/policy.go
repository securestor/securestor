//go:build unix

package agent

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/securestor/securestor/internal/sandbox"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/toolenv"
)

// RunJobCommand is the first argument that makes the program run one job.
const RunJobCommand = "run-job"

const (
	maxFileBytes = 32 << 30 // of a file a scanner unpacks or writes
	jobOOMScore  = 600      // a job goes before clamd, and clamd
	clamdOOM     = 300      // before the supervisor
)

// readable are the paths every program may read.
func (c *Config) readable() []string {
	paths := append(sandbox.SystemPaths(), c.DataDir)
	paths = append(paths, c.ReadPaths...)
	if self, err := os.Executable(); err == nil {
		paths = append(paths, self)
	}
	// Some hosts keep the resolver's file outside /etc.
	if real, err := filepath.EvalSymlinks("/etc/resolv.conf"); err == nil {
		paths = append(paths, real)
	}
	return paths
}

func (c *Config) limitFiles() bool { return c.Isolation != "degraded" }

// jobPolicy is for a job's process: it may write only its scratch folder.
func (c *Config) jobPolicy(scratch string) sandbox.Policy {
	return sandbox.Policy{Files: c.limitFiles(), Read: c.readable(), Write: []string{scratch}, List: []string{"/"},
		Reaper: true, OOMScore: jobOOMScore, MaxFileBytes: maxFileBytes}
}

// online are the programs that look packages up on the internet while they
// scan. All others are refused network connections.
func online(program string) bool {
	switch program {
	case "osv-scanner", // asks api.osv.dev about the packages it finds
		"cdxgen": // resolves a POM's dependencies with Maven
		return true
	case "trufflehog":
		return scanner.VerifySecrets()
	}
	return false
}

// confineTools puts each program a job starts in a sandbox within the job's:
// the artifact cannot be changed, and most programs get no network.
func confineTools(files bool, read []string, input, tmp string) {
	self, err := os.Executable()
	toolenv.Confine(func(program, path string, args []string) (string, []string) {
		p := sandbox.Policy{Files: files, Read: append(read[:len(read):len(read)], input), Write: []string{tmp}, NoNetwork: !online(program)}
		if program == "osv-scanner" {
			p.List = []string{"/"} // it walks down from the root to the file it scans
		}
		return wrapped(self, err, p, path, args)
	})
}

// confineUpdates is for the programs the supervisor starts itself. They
// download databases and see no artifact. The exception is clamd: jobs hand it
// opened artifacts, so it has no network and cannot change the signatures.
func (c *Config) confineUpdates(tmp string) {
	self, err := os.Executable()
	read := c.readable()
	toolenv.Confine(func(program, path string, args []string) (string, []string) {
		if program == "clamd" {
			return wrapped(self, err, c.clamdPolicy(args), path, args)
		}
		return wrapped(self, err, sandbox.Policy{Files: c.limitFiles(), Read: read, Write: []string{c.DataDir, tmp}}, path, args)
	})
}

// clamdPolicy lets clamd read its signatures and write the folder its
// configuration file is in.
func (c *Config) clamdPolicy(args []string) sandbox.Policy {
	p := sandbox.Policy{Files: c.limitFiles(), Read: append(append(sandbox.SystemPaths(), c.clamDir()), c.ReadPaths...),
		NoNetwork: true, OOMScore: clamdOOM, MaxFileBytes: maxFileBytes}
	for _, arg := range args {
		if conf, ok := strings.CutPrefix(arg, "--config-file="); ok {
			p.Write = []string{filepath.Dir(conf)}
		}
	}
	return p
}

func wrapped(self string, err error, p sandbox.Policy, path string, args []string) (string, []string) {
	if err == nil {
		var argv []string
		if argv, err = sandbox.Wrap(p, append([]string{path}, args...)); err == nil {
			return self, argv
		}
	}
	// Never start a scanner without its sandbox.
	return "/nonexistent/sandbox-unavailable: " + err.Error(), nil
}

// scannerEnv is this process's environment without the worker's settings, and
// with the given variables set.
func scannerEnv(set map[string]string) []string {
	env := []string{}
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if _, replaced := set[key]; replaced || strings.HasPrefix(key, "SCAN_WORKER_") {
			continue
		}
		env = append(env, kv)
	}
	for key, value := range set {
		env = append(env, key+"="+value)
	}
	return env
}
