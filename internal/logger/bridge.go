package logger

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
	"time"
)

// bridge turns lines written through the standard log package (log.Printf,
// or a *log.Logger from Std) into slog records. Those lines carry no
// level, so it reads one from a leading tag such as "[ERROR]" or "WARNING:",
// or failing that from words like "failed" or "error". The tag and any
// "[COMPONENT]" prefix are removed from the message.
type bridge struct{ component string }

var (
	leadingTagRE = regexp.MustCompile(`^\s*(?:\[[A-Za-z0-9 _.-]{1,32}\]\s*|(?i:(?:error|warn(?:ing)?|info|debug|fatal))\s*:\s*|[✅❌⚠️🔍🔐📦🚀ℹ️]+\s*)`)
	errorWords   = regexp.MustCompile(`(?i)\b(error|errors|failed|failure|fatal|panic|cannot|could not|unable)\b`)
	warnWords    = regexp.MustCompile(`(?i)\b(warn|warning|deprecated|retrying|skipping|fallback|falling back)\b`)
)

func (b bridge) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\r\n")
	lvl, msg := classify(msg)
	ctx := context.Background()
	h := slog.Default().Handler()
	if !h.Enabled(ctx, lvl) {
		return len(p), nil
	}
	r := slog.NewRecord(time.Now(), lvl, msg, 0)
	if b.component != "" {
		r.AddAttrs(slog.String("component", b.component))
	}
	return len(p), h.Handle(ctx, r)
}

// classify returns the line's level and the message without its tags.
func classify(msg string) (slog.Level, string) {
	lvl, tagged := slog.LevelInfo, false
	for {
		loc := leadingTagRE.FindStringIndex(msg)
		if loc == nil || loc[1] == 0 {
			break
		}
		tag := strings.ToUpper(strings.Trim(msg[:loc[1]], " []:"))
		switch {
		case strings.HasPrefix(tag, "ERROR") || strings.HasPrefix(tag, "FATAL") || strings.Contains(tag, "❌"):
			lvl, tagged = slog.LevelError, true
		case strings.HasPrefix(tag, "WARN") || strings.Contains(tag, "⚠"):
			lvl, tagged = slog.LevelWarn, true
		case tag == "DEBUG" || strings.Contains(tag, "🔍"):
			lvl, tagged = slog.LevelDebug, true
		case tag == "INFO":
			tagged = true
		}
		msg = msg[loc[1]:]
	}
	if !tagged {
		switch {
		case errorWords.MatchString(msg):
			lvl = slog.LevelError
		case warnWords.MatchString(msg):
			lvl = slog.LevelWarn
		}
	}
	return lvl, strings.TrimSpace(msg)
}
