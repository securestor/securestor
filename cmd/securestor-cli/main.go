// Command securestor-cli connects CI/CD pipelines to SecureStor: publish an
// artifact with its SBOM, signature and build provenance, then ask whether it
// meets the security policy before it is promoted or deployed.
//
//	export SECURESTOR_URL=https://securestor.example.com SECURESTOR_API_KEY=…
//	securestor-cli build start firmware-nightly        # in CI; prints the build ID
//	securestor-cli upload dist/app.tar.gz --repository releases --name app --version 1.4.0
//	securestor-cli sbom    --artifact-id $ID sbom.cdx.json
//	securestor-cli attest  --artifact-id $ID provenance.intoto.jsonl
//	securestor-cli check   --artifact-id $ID --require sbom,provenance --wait 15m
//
// check exits 0 when the artifact may be deployed, 1 when the policy fails,
// 2 when the scan did not finish in time, and 3 on usage or connection errors.
package main

import (
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"
)

// version is set by scripts/build_tools.sh. A tool installed with
// `go install …@v1.2.3` takes it from the module instead.
var version = "dev"

func init() {
	if info, ok := debug.ReadBuildInfo(); ok && version == "dev" && strings.HasPrefix(info.Main.Version, "v") {
		version = strings.TrimPrefix(info.Main.Version, "v")
	}
}

// Exit codes.
const (
	exitOK      = 0
	exitFail    = 1
	exitPending = 2
	exitError   = 3
)

type codedError struct {
	code int
	err  error
}

func (e *codedError) Error() string { return e.err.Error() }

var globals struct {
	server string
	apiKey string
	tenant string
}

// apiClient uses the API key when one is set, else signs in with the CI
// job's identity token (ci.go).
func apiClient() (*client, error) {
	key := globals.apiKey
	if strings.TrimSpace(key) == "" && strings.TrimSpace(globals.server) != "" {
		tok, err := ciCredential()
		if err != nil {
			return nil, err
		}
		key = tok
	}
	return newClient(globals.server, key, globals.tenant)
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "securestor-cli",
		Short:         "Publish artifacts to SecureStor and check them against the security policy",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVar(&globals.server, "server", os.Getenv("SECURESTOR_URL"), "SecureStor URL (env SECURESTOR_URL)")
	root.PersistentFlags().StringVar(&globals.apiKey, "api-key", os.Getenv("SECURESTOR_API_KEY"), "API key (env SECURESTOR_API_KEY)")
	root.PersistentFlags().StringVar(&globals.tenant, "tenant", os.Getenv("SECURESTOR_TENANT"), "tenant ID, when the key spans tenants (env SECURESTOR_TENANT)")
	root.AddCommand(newUploadCmd(), newCheckCmd(), newAttestCmd(), newSBOMCmd(), newSignCmd(), newPQKeygenCmd(), newCICmd(), newBuildCmd(),
		newVerifyPromotionCmd(), newVerifyRecallCmd(), newVerifyStorageReportCmd(), newPromotionKeysCmd())
	return root
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		var ee *codedError
		if errors.As(err, &ee) {
			os.Exit(ee.code)
		}
		os.Exit(exitError)
	}
}
