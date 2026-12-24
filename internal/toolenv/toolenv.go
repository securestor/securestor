// Package toolenv starts the external programs that read artifacts (scanners,
// SBOM generators, cosign) and the backup tools without the server's secrets.
//
// The server's environment holds the database password, the JWT secret and
// encryption keys. A program inherits all of it unless told otherwise, so a
// compromised scanner release, or one exploited by a crafted artifact, could
// read them. Programs started here get only the variables listed below.
package toolenv

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// shared are the variables every program gets: where to find things, how to
// reach the network, and which certificates to trust.
var shared = map[string]bool{
	"PATH": true, "HOME": true, "USER": true, "TMPDIR": true, "TZ": true, "LANG": true, "LC_ALL": true, "LC_CTYPE": true,
	"XDG_CACHE_HOME": true, "XDG_CONFIG_HOME": true, "XDG_DATA_HOME": true, "XDG_RUNTIME_DIR": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
	"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "REQUESTS_CA_BUNDLE": true, "CURL_CA_BUNDLE": true, "NODE_EXTRA_CA_CERTS": true,
	"PYTHONPATH": true, "JAVA_HOME": true, "GOMAXPROCS": true, "GOMEMLIMIT": true,
}

// own are the prefixes of a program's own settings. Only that program gets
// them: they can hold credentials, such as TRIVY_PASSWORD for a private mirror.
var own = map[string][]string{
	"trivy":       {"TRIVY_"},
	"grype":       {"GRYPE_"},
	"syft":        {"SYFT_"},
	"osv-scanner": {"OSV_"},
	"trufflehog":  {"TRUFFLEHOG_"},
	"depscan":     {"DEPSCAN_", "VDB_", "CDXGEN_"},
	"depscan-vdb": {"DEPSCAN_", "VDB_"},
	"blint":       {"BLINT_"},
	"cdxgen":      {"CDXGEN_", "MAVEN_", "MVN_", "NPM_CONFIG_", "npm_config_"},
	"cosign":      {"COSIGN_", "SIGSTORE_", "TUF_"},
	"postgres":    {"PG"}, // pg_dump and pg_restore
}

// never are own settings a program has no use for here.
var never = map[string]bool{
	"COSIGN_PASSWORD": true, // opens a signing key; the server only verifies
}

// For returns the environment for a program, by name, with extra appended.
func For(program string, extra ...string) []string {
	env := []string{}
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if never[key] {
			continue
		}
		if shared[key] || hasPrefix(key, own[program]) {
			env = append(env, kv)
		}
	}
	return append(env, extra...)
}

func hasPrefix(key string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

// Command is exec.CommandContext with the environment of For.
func Command(ctx context.Context, bin string, args ...string) *exec.Cmd {
	env := For(programName(bin, args))
	bin, args = Confined(bin, args)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	// A process the program leaves behind keeps its output open. Without a
	// limit, the scan would wait for that process.
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

var confine func(program, path string, args []string) (string, []string)

// Confine makes every program start through f, which returns the command to
// run instead. A scan worker uses it to put programs in a sandbox. Call it
// before any program is started.
func Confine(f func(program, path string, args []string) (string, []string)) { confine = f }

// Confined returns the command to run for a program. Code that builds its own
// exec.Cmd uses it; Command does so itself.
func Confined(bin string, args []string) (string, []string) {
	if confine == nil {
		return bin, args
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return bin, args // starting it fails with the usual error
	}
	return confine(programName(bin, args), path, args)
}

// programName is the file name of bin, or the module that "python3 -m" runs.
func programName(bin string, args []string) string {
	name := filepath.Base(bin)
	if strings.HasPrefix(name, "python") && len(args) > 1 && args[0] == "-m" {
		name, _, _ = strings.Cut(args[1], ".")
	}
	return name
}
