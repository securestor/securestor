// Package logger is SecureStor's one logging pipeline, built on log/slog.
//
// Every log line, whether written through slog, the standard log package or a
// *log.Logger from Std (for libraries that need one), leaves the process as
// one structured record:
//
//   - JSON by default (LOG_FORMAT=text for people reading a terminal), with
//     time, level, msg, service, version and environment on every line;
//   - leveled (LOG_LEVEL=debug|info|warn|error);
//   - carrying request_id, trace_id, span_id, tenant_id and user_id when the
//     call passes the request's context (slog.InfoContext(ctx, ...));
//   - redacted: secret-named attributes are replaced, and tokens, passwords
//     and email addresses are masked in messages and string values (redact.go).
//
// New code logs with slog and a context:
//
//	slog.InfoContext(ctx, "artifact uploaded", "artifact_id", id, "bytes", n)
//
// and never logs usernames, email addresses, client IPs or secrets: use the
// user, tenant and object IDs. Tests in discipline_test.go forbid log.Printf,
// fmt.Print outside CLI output, Printf on logger values, ad-hoc log.New and
// other logging libraries.
package logger

import (
	"context"
	"io"
	"log"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"
)

// Options configure Setup. Zero values mean: JSON, info, stdout.
type Options struct {
	Level       slog.Level
	Format      string // "json" (default) or "text"
	Service     string
	Version     string
	Environment string
	Output      io.Writer
	AddSource   bool
}

// OptionsFromEnv reads LOG_LEVEL, LOG_FORMAT and LOG_SOURCE.
func OptionsFromEnv(service, version, environment string) Options {
	return Options{
		Level:       ParseLevel(os.Getenv("LOG_LEVEL")),
		Format:      strings.ToLower(strings.TrimSpace(os.Getenv("LOG_FORMAT"))),
		Service:     service,
		Version:     version,
		Environment: environment,
		AddSource:   os.Getenv("LOG_SOURCE") == "true",
	}
}

// ParseLevel accepts debug, info, warn(ing), error and critical (as error);
// anything else is info.
func ParseLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error", "critical":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// level is shared by every handler Setup builds, so SetLevel takes effect
// at once everywhere.
var level = new(slog.LevelVar)

// SetLevel changes the minimum level at run time.
func SetLevel(l slog.Level) { level.Set(l) }

// Setup builds the pipeline, makes it slog's default and routes the standard
// log package through it. Call it first thing in main.
func Setup(o Options) *slog.Logger {
	l := slog.New(NewHandler(o))
	slog.SetDefault(l)
	// After SetDefault: the log package (log.Printf and friends) goes through
	// the level-inferring bridge instead of a fixed info level.
	log.SetFlags(0)
	log.SetPrefix("")
	log.SetOutput(bridge{component: ""})
	return l
}

// NewHandler returns the handler chain without installing it (tests, tools).
func NewHandler(o Options) slog.Handler {
	level.Set(o.Level)
	out := o.Output
	if out == nil {
		out = os.Stdout
	}
	ho := &slog.HandlerOptions{Level: level, AddSource: o.AddSource, ReplaceAttr: replaceAttr}
	var h slog.Handler
	if o.Format == "text" {
		h = slog.NewTextHandler(out, ho)
	} else {
		h = slog.NewJSONHandler(out, ho)
	}
	var attrs []slog.Attr
	if o.Service != "" {
		attrs = append(attrs, slog.String("service", o.Service))
	}
	if o.Version != "" {
		attrs = append(attrs, slog.String("version", o.Version))
	}
	if o.Environment != "" {
		attrs = append(attrs, slog.String("env", o.Environment))
	}
	if len(attrs) > 0 {
		h = h.WithAttrs(attrs)
	}
	return contextHandler{h}
}

// replaceAttr redacts by key, scrubs string values and writes UTC times.
func replaceAttr(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 && a.Key == slog.TimeKey {
		return slog.Time(slog.TimeKey, a.Value.Time().UTC())
	}
	if len(groups) == 0 && (a.Key == slog.LevelKey || a.Key == slog.MessageKey || a.Key == slog.SourceKey) {
		return a
	}
	if SensitiveKey(a.Key) {
		return slog.String(a.Key, Redacted)
	}
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, Scrub(a.Value.String()))
	case slog.KindAny:
		if err, ok := a.Value.Any().(error); ok && err != nil {
			return slog.String(a.Key, Scrub(err.Error()))
		}
	}
	return a
}

// contextHandler adds the request's IDs from the context and scrubs the
// message; attribute values are scrubbed by replaceAttr.
type contextHandler struct{ slog.Handler }

func (h contextHandler) Handle(ctx context.Context, r slog.Record) error {
	r.Message = Scrub(r.Message)
	if ctx != nil {
		r.AddAttrs(requestAttrs(ctx)...)
	}
	return h.Handler.Handle(ctx, r)
}

func (h contextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return contextHandler{h.Handler.WithAttrs(attrs)}
}

func (h contextHandler) WithGroup(name string) slog.Handler {
	return contextHandler{h.Handler.WithGroup(name)}
}

// Std returns a *log.Logger whose lines go through the pipeline, tagged with
// component, for libraries that only accept a *log.Logger or io.Writer
// (gin.DefaultWriter, net/http.Server.ErrorLog). Application code logs with
// slog directly.
func Std(component string) *log.Logger {
	return log.New(bridge{component: component}, "", 0)
}

// version is the release, set at build time:
// -ldflags "-X github.com/securestor/securestor/internal/logger.version=1.4.0"
var version string

// BuildVersion returns the release, else the module version or the VCS
// revision the binary was built from. It is empty when none is known.
func BuildVersion() string {
	if version != "" {
		return version
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" && len(s.Value) >= 12 {
			return s.Value[:12]
		}
	}
	return ""
}

// SetupFromEnv configures the pipeline for a SecureStor binary from
// LOG_LEVEL, LOG_FORMAT, LOG_SOURCE and ENVIRONMENT.
func SetupFromEnv(service string) *slog.Logger {
	env := os.Getenv("ENVIRONMENT")
	if env == "" {
		env = "development"
	}
	return Setup(OptionsFromEnv(service, BuildVersion(), env))
}
