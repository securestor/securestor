package sbom

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
	"github.com/securestor/securestor/internal/unpack"
)

// Generation of CycloneDX SBOMs from artifact content with syft.
//
// The generator runs syft as a child process (never through a shell) on the plaintext copy
// of an artifact that the scan pipeline already holds. Everything syft writes (its own
// unpacked copy of archives included) stays inside a private 0700 staging directory that is
// removed when generation ends, the child gets a minimal environment (no application
// secrets), and both run time and output size are bounded.

// Defaults for GeneratorConfig.
const (
	DefaultGenerationTimeout = 5 * time.Minute
	DefaultMaxConcurrent     = 2
	// ToolSyft is the generator name recorded for syft-produced documents.
	ToolSyft = "syft"
	// ToolCdxgen is the generator name recorded for cdxgen-produced documents (Maven POMs).
	ToolCdxgen = "cdxgen"
	// ToolSupplied is recorded when the artifact itself is the SBOM.
	ToolSupplied = "supplied"

	stderrTailBytes = 4 << 10
	maxErrorText    = 500
)

// MetaGeneration is the scan metadata key holding the outcome of SBOM generation.
const MetaGeneration = "sbom_generation"

// Values of the "status" field recorded under MetaGeneration.
const (
	// GenStatusGenerated: a document was produced and is now the artifact's current SBOM.
	GenStatusGenerated = "generated"
	// GenStatusKeptExisting: a document was produced but a customer-supplied SBOM (uploaded
	// or bundled in the artifact) has precedence and stays current.
	GenStatusKeptExisting = "kept_existing"
	// GenStatusEmpty: the generator ran but found no components (e.g. an opaque binary).
	GenStatusEmpty       = "empty"
	GenStatusFailed      = "failed"
	GenStatusTimeout     = "timeout"
	GenStatusTooLarge    = "too_large"
	GenStatusUnavailable = "unavailable"
	GenStatusDisabled    = "disabled"
	GenStatusStoreFailed = "store_failed"
	// GenStatusSkipped: generation is enabled but nothing is configured to store the result.
	GenStatusSkipped = "skipped"
)

var (
	ErrGenerationDisabled   = errors.New("sbom generation disabled")
	ErrGeneratorUnavailable = errors.New("sbom generator not available")
	ErrGenerationTimeout    = errors.New("sbom generation timed out")
	ErrGenerationFailed     = errors.New("sbom generation failed")
	ErrOutputTooLarge       = errors.New("sbom generator output too large")
	ErrNoComponents         = errors.New("sbom generator found no components")
)

// GenerationStatus maps an error returned by Generate (or nil) to a MetaGeneration status.
func GenerationStatus(err error) string {
	switch {
	case err == nil:
		return GenStatusGenerated
	case errors.Is(err, ErrGenerationDisabled):
		return GenStatusDisabled
	case errors.Is(err, ErrGeneratorUnavailable):
		return GenStatusUnavailable
	case errors.Is(err, ErrGenerationTimeout):
		return GenStatusTimeout
	case errors.Is(err, ErrOutputTooLarge), errors.Is(err, ErrTooLarge):
		return GenStatusTooLarge
	case errors.Is(err, ErrNoComponents):
		return GenStatusEmpty
	default:
		return GenStatusFailed
	}
}

// GenerationError is the reverse of GenerationStatus, for an error that came
// from another process as a status and a message.
func GenerationError(status, message string) error {
	kind := map[string]error{
		GenStatusDisabled:    ErrGenerationDisabled,
		GenStatusUnavailable: ErrGeneratorUnavailable,
		GenStatusTimeout:     ErrGenerationTimeout,
		GenStatusTooLarge:    ErrOutputTooLarge,
		GenStatusEmpty:       ErrNoComponents,
	}[status]
	if kind == nil {
		kind = ErrGenerationFailed
	}
	return fmt.Errorf("%w: %s", kind, strings.TrimPrefix(message, kind.Error()+": "))
}

// Remote generates SBOMs in another process.
type Remote interface {
	Ready() error
	Generate(ctx context.Context, path, nameHint, artifactType string) ([]byte, error)
}

// ErrorText returns err's message bounded for storage in scan metadata.
func ErrorText(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if len(msg) > maxErrorText {
		msg = msg[:maxErrorText] + "..."
	}
	return msg
}

// GeneratorConfig configures a Generator.
type GeneratorConfig struct {
	// Enabled turns generation on (SBOM_GENERATION_ENABLED, default true).
	Enabled bool
	// Binary is an explicit path to syft (SYFT_PATH). Empty means look "syft" up in PATH.
	Binary string
	// Timeout bounds one generation, retries included (SBOM_TIMEOUT, default 5m).
	Timeout time.Duration
	// MaxOutputBytes caps the document size (SBOM_MAX_BYTES, default and upper bound
	// MaxDocumentBytes, the largest document the store accepts).
	MaxOutputBytes int
	// MaxConcurrent bounds simultaneous generator processes (SBOM_MAX_CONCURRENT, default 2).
	MaxConcurrent int
	// TempDir is where the private staging directory is created (default os.TempDir()).
	TempDir string
}

// GeneratorConfigFromEnv reads the configuration from the environment. Invalid values fall
// back to the defaults.
func GeneratorConfigFromEnv(tempDir string) GeneratorConfig {
	cfg := GeneratorConfig{
		Enabled:        true,
		Binary:         strings.TrimSpace(os.Getenv("SYFT_PATH")),
		Timeout:        DefaultGenerationTimeout,
		MaxOutputBytes: MaxDocumentBytes,
		MaxConcurrent:  DefaultMaxConcurrent,
		TempDir:        tempDir,
	}
	if v := strings.TrimSpace(os.Getenv("SBOM_GENERATION_ENABLED")); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Enabled = b
		}
	}
	if v := strings.TrimSpace(os.Getenv("SBOM_TIMEOUT")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			cfg.Timeout = d
		} else if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Timeout = time.Duration(n) * time.Second
		}
	}
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("SBOM_MAX_BYTES"))); err == nil && n > 0 {
		cfg.MaxOutputBytes = n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("SBOM_MAX_CONCURRENT"))); err == nil && n > 0 {
		cfg.MaxConcurrent = n
	}
	return cfg
}

// Runner executes the generator binary. Tests substitute a fake.
type Runner interface {
	Run(ctx context.Context, bin string, args, env []string, stdout, stderr io.Writer) error
}

// ExecRunner runs the binary directly with os/exec: no shell, no stdin, killed when ctx ends.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, bin string, args, env []string, stdout, stderr io.Writer) error {
	bin, args = toolenv.Confined(bin, args)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	cmd.Stdin = nil
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	// If the child leaves its output pipes open after being killed, stop waiting anyway.
	cmd.WaitDelay = 5 * time.Second
	return cmd.Run()
}

// Generated is a validated SBOM produced by a generator.
type Generated struct {
	Data        []byte
	Doc         *Document
	Tool        string
	ToolVersion string
	GeneratedAt time.Time
	Duration    time.Duration
}

// SHA256 is the hex digest of Data.
func (g *Generated) SHA256() string { return g.Doc.SHA256 }

// GeneratorID identifies the tool, e.g. "syft@1.18.1" ("syft" when the version is unknown).
func (g *Generated) GeneratorID() string {
	if g.ToolVersion == "" {
		return g.Tool
	}
	return g.Tool + "@" + g.ToolVersion
}

// Metadata returns the fields recorded in scan metadata for a produced document.
func (g *Generated) Metadata() map[string]interface{} {
	return map[string]interface{}{
		"generator":         g.Tool,
		"generator_version": g.ToolVersion,
		"format":            g.Doc.Format,
		"spec_version":      g.Doc.SpecVersion,
		"sha256":            g.Doc.SHA256,
		"size_bytes":        g.Doc.Size,
		"components":        len(g.Doc.Components),
		"generated_at":      g.GeneratedAt.UTC().Format(time.RFC3339),
		"duration_ms":       g.Duration.Milliseconds(),
	}
}

// NewGenerated validates a CycloneDX document produced by tool (for example cdxgen output)
// and wraps it as a Generated.
func NewGenerated(data []byte, tool string) (*Generated, error) {
	doc, err := validateGenerated(data, len(data)+1)
	if err != nil {
		return nil, err
	}
	return &Generated{Data: data, Doc: doc, Tool: tool, ToolVersion: toolVersion(data, tool), GeneratedAt: time.Now().UTC()}, nil
}

// Generator produces CycloneDX JSON SBOMs with syft.
type Generator struct {
	cfg      GeneratorConfig
	runner   Runner
	lookPath func(string) (string, error)
	sem      chan struct{}
	remote   Remote
}

// UseRemote makes the generator send its work to r (nil: run Syft here).
func (g *Generator) UseRemote(r Remote) { g.remote = r }

// NewGenerator returns a Generator. A nil runner means ExecRunner.
func NewGenerator(cfg GeneratorConfig, runner Runner) *Generator {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultGenerationTimeout
	}
	if cfg.MaxOutputBytes <= 0 || cfg.MaxOutputBytes > MaxDocumentBytes {
		cfg.MaxOutputBytes = MaxDocumentBytes
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = DefaultMaxConcurrent
	}
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Generator{cfg: cfg, runner: runner, lookPath: exec.LookPath, sem: make(chan struct{}, cfg.MaxConcurrent)}
}

// Enabled reports whether generation is turned on.
func (g *Generator) Enabled() bool { return g != nil && g.cfg.Enabled }

// Ready reports why the generator cannot run, or nil when it is enabled and syft is found.
func (g *Generator) Ready() error {
	if !g.Enabled() {
		return fmt.Errorf("%w: SBOM generation is disabled", ErrGeneratorUnavailable)
	}
	if g.remote != nil {
		return g.remote.Ready()
	}
	_, err := g.binary()
	return err
}

func (g *Generator) binary() (string, error) {
	if g.cfg.Binary != "" {
		if !filepath.IsAbs(g.cfg.Binary) {
			return "", fmt.Errorf("%w: SYFT_PATH must be an absolute path", ErrGeneratorUnavailable)
		}
		st, err := os.Stat(g.cfg.Binary)
		if err != nil || st.IsDir() || st.Mode().Perm()&0o111 == 0 {
			return "", fmt.Errorf("%w: SYFT_PATH %q is not an executable file", ErrGeneratorUnavailable, g.cfg.Binary)
		}
		return g.cfg.Binary, nil
	}
	p, err := g.lookPath("syft")
	if err != nil {
		return "", fmt.Errorf("%w: syft not found in PATH", ErrGeneratorUnavailable)
	}
	if !filepath.IsAbs(p) {
		// Never run a binary resolved relative to the working directory.
		if p, err = filepath.Abs(p); err != nil {
			return "", fmt.Errorf("%w: %v", ErrGeneratorUnavailable, err)
		}
	}
	return p, nil
}

// legacyCLI matches the errors an older syft (before the "scan" subcommand) prints for
// "syft scan <src>", in which case "syft packages <src>" is used instead.
var legacyCLI = regexp.MustCompile(`(?i)unknown command|accepts at most 1 arg|unknown flag`)

// SyftOptions are the options Syft needs besides the file, which has the given name. The npm
// packages in a Debian or RPM package are installed ones, often without a lock file. Syft lists
// these in container images by default, but not in a folder, which it takes for source code.
func SyftOptions(name string) []string {
	if unpack.IsSystemPackage(name) {
		return []string{"--select-catalogers", "+javascript-package-cataloger"}
	}
	return nil
}

// Generate produces a CycloneDX JSON SBOM for the file at path. nameHint (the artifact's
// file name) and artifactType are used only to give the staged file a name whose extension
// lets syft pick the right catalogers; they are sanitised and never passed to a shell.
func (g *Generator) Generate(ctx context.Context, path, nameHint, artifactType string) (*Generated, error) {
	if !g.Enabled() {
		return nil, ErrGenerationDisabled
	}
	isSBOM, _ := IsFile(path) // an unreadable file is reported below
	if isSBOM {
		if gen, err := supplied(path); gen != nil || err != nil {
			return gen, err
		}
	}
	if g.remote != nil {
		start := time.Now()
		data, err := g.remote.Generate(ctx, path, nameHint, artifactType)
		if err != nil {
			return nil, err
		}
		doc, err := validateGenerated(data, g.cfg.MaxOutputBytes)
		if err != nil {
			return nil, err
		}
		return &Generated{Data: data, Doc: doc, Tool: ToolSyft, ToolVersion: toolVersion(data, ToolSyft),
			GeneratedAt: time.Now().UTC(), Duration: time.Since(start)}, nil
	}
	bin, err := g.binary()
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: artifact content is not a readable file", ErrGenerationFailed)
	}

	select {
	case g.sem <- struct{}{}:
		defer func() { <-g.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	stage, err := os.MkdirTemp(g.cfg.TempDir, "sbom-gen-")
	if err != nil {
		return nil, fmt.Errorf("%w: staging directory: %v", ErrGenerationFailed, err)
	}
	defer os.RemoveAll(stage)
	tmp := filepath.Join(stage, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return nil, fmt.Errorf("%w: staging directory: %v", ErrGenerationFailed, err)
	}
	staged, err := stageInput(stage, path, nameHint, artifactType)
	if err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithTimeout(ctx, g.cfg.Timeout)
	defer cancel()
	env := childEnv(stage, tmp)
	start := time.Now()

	verb := "scan"
	if isSBOM {
		verb = "convert" // scan lists nothing in an SBOM
	}
	args := []string{verb, staged, "-o", "cyclonedx-json", "-q"}
	// Syft opens only the package itself, not the archives inside it. What a
	// limit leaves out, the vulnerability scan reports.
	if t := strings.ToLower(artifactType); !isSBOM && t != "docker" && t != "oci" {
		name, content := filepath.Base(staged), filepath.Join(stage, "content")
		if err := os.Mkdir(content, 0o700); err != nil {
			return nil, fmt.Errorf("%w: staging directory: %v", ErrGenerationFailed, err)
		}
		if found, _, err := unpack.Nested(runCtx, staged, name, content); err == nil && found {
			args = append([]string{verb, content}, append(args[2:], "--source-name", name)...)
			args = append(args, SyftOptions(name)...)
		}
	}
	data, err := g.run(runCtx, cancel, bin, args, env)
	if err != nil && errors.Is(err, errLegacyCLI) {
		data, err = g.run(runCtx, cancel, bin, append([]string{"packages"}, args[1:]...), env)
	}
	if err != nil {
		switch {
		case errors.Is(err, ErrOutputTooLarge):
			return nil, err
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case runCtx.Err() == context.DeadlineExceeded:
			return nil, fmt.Errorf("%w after %s", ErrGenerationTimeout, g.cfg.Timeout)
		}
		return nil, err
	}

	doc, err := validateGenerated(data, g.cfg.MaxOutputBytes)
	if err != nil {
		return nil, err
	}
	return &Generated{
		Data:        data,
		Doc:         doc,
		Tool:        ToolSyft,
		ToolVersion: toolVersion(data, ToolSyft),
		GeneratedAt: time.Now().UTC(),
		Duration:    time.Since(start),
	}, nil
}

// supplied returns the SBOM at path as it is, or nil when it is in a format
// that must be converted first.
func supplied(path string) (*Generated, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: artifact content is not a readable file", ErrGenerationFailed)
	}
	if st.Size() > MaxDocumentBytes {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrOutputTooLarge, MaxDocumentBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: artifact content is not a readable file", ErrGenerationFailed)
	}
	doc, err := Parse(data)
	if err != nil {
		if errors.Is(err, ErrTooLarge) {
			return nil, fmt.Errorf("%w: %v", ErrOutputTooLarge, err)
		}
		return nil, nil
	}
	return &Generated{Data: data, Doc: doc, Tool: ToolSupplied, GeneratedAt: time.Now().UTC()}, nil
}

var errLegacyCLI = errors.New("legacy syft cli")

func (g *Generator) run(ctx context.Context, cancel context.CancelFunc, bin string, args, env []string) ([]byte, error) {
	stdout := &capWriter{max: g.cfg.MaxOutputBytes, onOverflow: cancel}
	stderr := &tailWriter{max: stderrTailBytes}
	err := g.runner.Run(ctx, bin, args, env, stdout, stderr)
	if stdout.overflow {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrOutputTooLarge, g.cfg.MaxOutputBytes)
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if args[0] == "scan" && legacyCLI.MatchString(msg) {
			return nil, errLegacyCLI
		}
		if msg != "" {
			return nil, fmt.Errorf("%w: syft %s: %v: %s", ErrGenerationFailed, args[0], err, msg)
		}
		return nil, fmt.Errorf("%w: syft %s: %v", ErrGenerationFailed, args[0], err)
	}
	return stdout.buf.Bytes(), nil
}

// validateGenerated checks the output is a CycloneDX JSON document with components.
func validateGenerated(data []byte, maxBytes int) (*Document, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("%w: generator produced no output", ErrGenerationFailed)
	}
	if len(data) > maxBytes || len(data) > MaxDocumentBytes {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrOutputTooLarge, min(maxBytes, MaxDocumentBytes))
	}
	var probe struct {
		BomFormat  string            `json:"bomFormat"`
		Components []json.RawMessage `json:"components"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("%w: output is not valid JSON", ErrGenerationFailed)
	}
	if !strings.EqualFold(probe.BomFormat, "CycloneDX") {
		return nil, fmt.Errorf("%w: output is not a CycloneDX document", ErrGenerationFailed)
	}
	if len(probe.Components) == 0 {
		return nil, ErrNoComponents
	}
	doc, err := Parse(data)
	if err != nil {
		if errors.Is(err, ErrTooLarge) {
			return nil, fmt.Errorf("%w: %v", ErrOutputTooLarge, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrGenerationFailed, err)
	}
	return doc, nil
}

// toolVersion reads the generating tool's version from CycloneDX metadata.tools, in either
// the 1.5+ ({"components": [...]}) or the legacy (array) shape.
func toolVersion(data []byte, tool string) string {
	var d struct {
		Metadata struct {
			Tools json.RawMessage `json:"tools"`
		} `json:"metadata"`
	}
	if json.Unmarshal(data, &d) != nil || len(d.Metadata.Tools) == 0 {
		return ""
	}
	type entry struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var list []entry
	if json.Unmarshal(d.Metadata.Tools, &list) != nil {
		var obj struct {
			Components []entry `json:"components"`
		}
		if json.Unmarshal(d.Metadata.Tools, &obj) != nil {
			return ""
		}
		list = obj.Components
	}
	for _, e := range list {
		if strings.Contains(strings.ToLower(e.Name), tool) {
			return sanitizeVersion(e.Version)
		}
	}
	return ""
}

var versionRe = regexp.MustCompile(`^[A-Za-z0-9.+_-]{1,64}$`)

func sanitizeVersion(v string) string {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if !versionRe.MatchString(v) {
		return ""
	}
	return v
}

// childEnv is the generator's whole environment: only what it needs, so application
// secrets in the server's environment never reach the child. SYFT_* settings (other than
// update checks, which are always off) are passed through for operator tuning.
func childEnv(home, tmp string) []string {
	env := []string{
		"HOME=" + home,
		"TMPDIR=" + tmp,
		"XDG_CACHE_HOME=" + filepath.Join(home, "cache"),
		"XDG_CONFIG_HOME=" + filepath.Join(home, "config"),
		"SYFT_CHECK_FOR_APP_UPDATE=false",
	}
	if p := os.Getenv("PATH"); p != "" {
		env = append(env, "PATH="+p)
	}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "SYFT_") && !strings.HasPrefix(kv, "SYFT_CHECK_FOR_APP_UPDATE=") && !strings.HasPrefix(kv, "SYFT_PATH=") {
			env = append(env, kv)
		}
	}
	return env
}

var unsafeNameChars = regexp.MustCompile(`[^A-Za-z0-9._+-]`)

// knownExtensions are suffixes syft's catalogers key on.
var knownExtensions = []string{
	".tar.gz", ".tgz", ".tar", ".zip", ".jar", ".war", ".ear", ".jpi", ".hpi", ".whl", ".egg",
	".gem", ".nupkg", ".apk", ".deb", ".rpm", ".tar.xz", ".tar.bz2", ".tar.zst",
}

// StageName returns a safe file name for the staged artifact: the base name of hint with
// unsafe characters replaced and, when it has no extension syft recognises, one inferred
// from the artifact type or the content's magic bytes.
func StageName(hint, artifactType string, head []byte) string {
	name := filepath.Base(strings.ReplaceAll(hint, "\\", "/"))
	name = unsafeNameChars.ReplaceAllString(name, "_")
	name = strings.TrimLeft(name, ".-")
	if len(name) > 100 {
		name = name[len(name)-100:]
	}
	if name == "" || name == "_" {
		name = "artifact"
	}
	lower := strings.ToLower(name)
	for _, ext := range knownExtensions {
		if strings.HasSuffix(lower, ext) {
			return name
		}
	}
	return name + inferExtension(artifactType, head)
}

func inferExtension(artifactType string, head []byte) string {
	isZip := bytes.HasPrefix(head, []byte("PK\x03\x04"))
	isGzip := bytes.HasPrefix(head, []byte{0x1f, 0x8b})
	isTar := len(head) >= 262 && bytes.Equal(head[257:262], []byte("ustar"))
	switch strings.ToLower(artifactType) {
	case "maven":
		if isZip || len(head) == 0 {
			return ".jar"
		}
	case "npm", "helm":
		if isGzip || len(head) == 0 {
			return ".tgz"
		}
	case "pypi":
		if isZip {
			return ".whl"
		}
		if isGzip {
			return ".tar.gz"
		}
	case "nuget":
		if isZip || len(head) == 0 {
			return ".nupkg"
		}
	case "apt":
		return ".deb"
	case "rpm":
		return ".rpm"
	case "docker", "oci":
		if isTar || len(head) == 0 {
			return ".tar"
		}
	}
	switch {
	case isZip:
		return ".zip"
	case isGzip:
		return ".tar.gz"
	case isTar:
		return ".tar"
	}
	return ""
}

// stageInput exposes the artifact to syft under StageName inside the private staging
// directory: a hard link (no second plaintext copy; the original is wiped by the caller),
// falling back to a symlink across file systems.
func stageInput(stage, path, nameHint, artifactType string) (string, error) {
	head := make([]byte, 512)
	if f, err := os.Open(path); err == nil {
		n, _ := io.ReadFull(f, head)
		head = head[:n]
		f.Close()
	} else {
		head = nil
	}
	name := StageName(nameHint, artifactType, head)
	// Maven repositories name a POM <artifact>-<version>.pom; Syft reads only pom.xml
	if strings.EqualFold(filepath.Ext(nameHint), ".pom") {
		name = "pom.xml"
	}
	staged := filepath.Join(stage, name)
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrGenerationFailed, err)
	}
	if err := os.Link(abs, staged); err != nil {
		if err := os.Symlink(abs, staged); err != nil {
			return "", fmt.Errorf("%w: stage artifact: %v", ErrGenerationFailed, err)
		}
	}
	return staged, nil
}

// capWriter buffers up to max bytes and fails (and cancels the child) beyond that.
type capWriter struct {
	buf        bytes.Buffer
	max        int
	overflow   bool
	onOverflow func()
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.overflow {
		return 0, ErrOutputTooLarge
	}
	if w.buf.Len()+len(p) > w.max {
		w.overflow = true
		if w.onOverflow != nil {
			w.onOverflow()
		}
		return 0, ErrOutputTooLarge
	}
	return w.buf.Write(p)
}

// tailWriter keeps the last max bytes written (for error messages).
type tailWriter struct {
	buf []byte
	max int
}

func (w *tailWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	if len(w.buf) > w.max {
		w.buf = append([]byte(nil), w.buf[len(w.buf)-w.max:]...)
	}
	return len(p), nil
}

func (w *tailWriter) String() string { return string(w.buf) }
