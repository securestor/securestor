// Command securestor-migrate copies packages from JFrog Artifactory or Sonatype
// Nexus into SecureStor.
//
// npm, PyPI and Docker content goes through SecureStor's native registries
// (an API key authenticates); Maven and generic files go through the hosted
// upload API (a user login or session token authenticates). Every copied file
// is scanned on arrival like any other upload. A state file makes reruns skip
// what was already copied.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/securestor/securestor/internal/logger"
	"github.com/securestor/securestor/internal/migrate"
)

// version is set by scripts/build_tools.sh. A tool installed with
// `go install …@v1.2.3` takes it from the module instead.
var version = "dev"

func init() {
	if info, ok := debug.ReadBuildInfo(); ok && version == "dev" && strings.HasPrefix(info.Main.Version, "v") {
		version = strings.TrimPrefix(info.Main.Version, "v")
	}
}

const usage = `securestor-migrate copies a repository from Artifactory or Nexus into SecureStor.

Examples:
  # npm (also: -format pypi)
  SOURCE_PASSWORD=... SECURESTOR_API_KEY=key_id:secret securestor-migrate \
    -source artifactory -source-url https://acme.jfrog.io/artifactory -source-repo npm-local -source-user ci \
    -format npm -dest-url https://securestor.acme.com -dest-repo npm

  # Docker (registry roots: Artifactory .../artifactory/api/docker/<repo>, Nexus the connector URL)
  securestor-migrate -format docker -source-registry https://acme.jfrog.io/artifactory/api/docker/docker-local \
    -source-user ci -dest-url https://securestor.acme.com -dest-repo containers

  # Maven or generic files, through the hosted upload API
  SECURESTOR_PASSWORD=... securestor-migrate -source nexus -source-url https://nexus.acme.com -source-repo maven-releases \
    -format maven -dest-url https://securestor.acme.com -dest-repo-id <repository uuid> -dest-user admin

Secrets are read from the environment: SOURCE_PASSWORD, SOURCE_TOKEN,
SECURESTOR_API_KEY, SECURESTOR_PASSWORD, SECURESTOR_TOKEN.

Flags:
`

func main() {
	logger.SetupFromEnv("securestor-migrate")
	os.Exit(run())
}

func run() int {
	fs := flag.NewFlagSet("securestor-migrate", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage); fs.PrintDefaults() }
	var (
		source      = fs.String("source", "", "artifactory or nexus (file formats)")
		sourceURL   = fs.String("source-url", "", "Artifactory base URL (…/artifactory) or Nexus base URL")
		sourceRepo  = fs.String("source-repo", "", "source repository key")
		sourceUser  = fs.String("source-user", "", "source user name (password in SOURCE_PASSWORD, or SOURCE_TOKEN)")
		sourceReg   = fs.String("source-registry", "", "docker: source Registry v2 root URL")
		images      = fs.String("images", "", "docker: comma-separated image names (default: the source catalog)")
		format      = fs.String("format", "", "npm, pypi, docker, maven or generic")
		destURL     = fs.String("dest-url", "", "SecureStor URL")
		destRepo    = fs.String("dest-repo", "", "npm, pypi, docker: SecureStor repository name")
		destRepoID  = fs.String("dest-repo-id", "", "maven, generic: SecureStor repository ID")
		destUser    = fs.String("dest-user", "", "maven, generic: SecureStor user (password in SECURESTOR_PASSWORD), or set SECURESTOR_TOKEN")
		prefix      = fs.String("path-prefix", "", "only migrate paths (or docker images) starting with this")
		statePath   = fs.String("state", "securestor-migrate.state", "file recording copied items, for resuming (empty: none)")
		dryRun      = fs.Bool("dry-run", false, "list what would be copied without copying")
		concurrency = fs.Int("concurrency", 4, "parallel file copies")
		maxMB       = fs.Int64("max-file-mb", 2048, "largest file to download, in MiB")
		timeout     = fs.Duration("http-timeout", 10*time.Minute, "timeout per HTTP request")
		showVersion = fs.Bool("version", false, "print the version and exit")
	)
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Println("securestor-migrate version", version)
		return 0
	}
	fail := func(msg string, args ...interface{}) int {
		fmt.Fprintf(os.Stderr, "securestor-migrate: "+msg+"\n", args...)
		return 2
	}
	*format = strings.ToLower(*format)
	switch *format {
	case migrate.FormatNPM, migrate.FormatPyPI, migrate.FormatDocker, migrate.FormatMaven, migrate.FormatGeneric:
	default:
		return fail("-format must be npm, pypi, docker, maven or generic")
	}
	if *destURL == "" {
		return fail("-dest-url is required")
	}

	hc := &http.Client{Timeout: *timeout}
	newClient := func(c migrate.Credentials) *migrate.Client {
		return &migrate.Client{HTTP: hc, Creds: c, MaxBytes: *maxMB << 20, Retries: 3}
	}
	srcCreds := migrate.Credentials{User: *sourceUser, Password: os.Getenv("SOURCE_PASSWORD"), Token: os.Getenv("SOURCE_TOKEN")}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	state, err := migrate.OpenState(*statePath)
	if err != nil {
		return fail("state file: %v", err)
	}
	defer state.Close()

	opts := migrate.Options{
		Format: *format, PathPrefix: *prefix, DryRun: *dryRun, Concurrency: *concurrency, State: state,
		Logf: func(f string, a ...interface{}) { fmt.Printf(time.Now().Format("15:04:05 ")+f+"\n", a...) },
	}
	apiKey := os.Getenv("SECURESTOR_API_KEY")

	if *format == migrate.FormatDocker {
		if *sourceReg == "" || *destRepo == "" {
			return fail("docker needs -source-registry and -dest-repo")
		}
		if apiKey == "" && !*dryRun {
			return fail("set SECURESTOR_API_KEY to an API key with artifact write access")
		}
		opts.SrcRegistry = &migrate.Registry{Root: *sourceReg, Client: newClient(srcCreds)}
		opts.DstRegistry = &migrate.Registry{Root: *destURL, Prefix: *destRepo + "/", Client: newClient(migrate.Credentials{Token: apiKey})}
		for _, im := range strings.Split(*images, ",") {
			if im = strings.TrimSpace(im); im != "" {
				opts.Images = append(opts.Images, im)
			}
		}
	} else {
		if *sourceURL == "" || *sourceRepo == "" {
			return fail("-source-url and -source-repo are required")
		}
		switch strings.ToLower(*source) {
		case "artifactory":
			opts.Source = &migrate.Artifactory{BaseURL: *sourceURL, Repo: *sourceRepo, Client: newClient(srcCreds)}
		case "nexus":
			opts.Source = &migrate.Nexus{BaseURL: *sourceURL, Repo: *sourceRepo, Client: newClient(srcCreds)}
		default:
			return fail("-source must be artifactory or nexus")
		}
		opts.SourceRef = strings.ToLower(*source) + ":" + *sourceRepo
		dest := &migrate.Dest{BaseURL: *destURL, Repo: *destRepo, RepoID: *destRepoID, APIKey: apiKey, Client: newClient(migrate.Credentials{})}
		if *format == migrate.FormatNPM || *format == migrate.FormatPyPI {
			if *destRepo == "" {
				return fail("-dest-repo is required for %s", *format)
			}
			if apiKey == "" && !*dryRun {
				return fail("set SECURESTOR_API_KEY to an API key with artifact write access")
			}
		} else {
			if *destRepoID == "" {
				return fail("-dest-repo-id is required for %s", *format)
			}
			dest.Token = os.Getenv("SECURESTOR_TOKEN")
			if dest.Token == "" && !*dryRun {
				if *destUser == "" {
					return fail("set SECURESTOR_TOKEN, or -dest-user with SECURESTOR_PASSWORD")
				}
				if dest.Token, err = migrate.Login(ctx, newClient(migrate.Credentials{}), *destURL, *destUser, os.Getenv("SECURESTOR_PASSWORD")); err != nil {
					return fail("%v", err)
				}
			}
		}
		opts.Dest = dest
	}

	stats, err := migrate.Run(ctx, opts)
	fmt.Println("Done:", stats)
	if err != nil {
		fmt.Fprintln(os.Stderr, "securestor-migrate:", err)
		return 1
	}
	return 0
}
