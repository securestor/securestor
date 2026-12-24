package logger

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"strings"
	"testing"
)

// capture installs the pipeline writing to a buffer and returns a reader of
// the JSON records written so far.
func capture(t *testing.T, lvl slog.Level) func() []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	prevSlog, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
	Setup(Options{Level: lvl, Output: &buf, Service: "securestor", Version: "test", Environment: "ci"})
	t.Cleanup(func() {
		slog.SetDefault(prevSlog)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
	return func() []map[string]any {
		var out []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if line == "" {
				continue
			}
			m := map[string]any{}
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				t.Fatalf("not JSON: %q: %v", line, err)
			}
			out = append(out, m)
		}
		return out
	}
}

func TestJSONRecordsCarryServiceAndRequestIDs(t *testing.T) {
	read := capture(t, slog.LevelInfo)
	ri := &RequestInfo{RequestID: "req-12345678", TraceID: NewTraceID(), SpanID: NewSpanID()}
	ctx := WithRequest(context.Background(), ri)
	ri.SetPrincipal("tenant-1", "user-1")

	slog.InfoContext(ctx, "artifact uploaded", "artifact_id", "a1")

	recs := read()
	if len(recs) != 1 {
		t.Fatalf("want 1 record, got %d", len(recs))
	}
	r := recs[0]
	for k, want := range map[string]string{
		"msg": "artifact uploaded", "level": "INFO", "service": "securestor", "version": "test", "env": "ci",
		"request_id": "req-12345678", "trace_id": ri.TraceID, "span_id": ri.SpanID,
		"tenant_id": "tenant-1", "user_id": "user-1", "artifact_id": "a1",
	} {
		if r[k] != want {
			t.Errorf("%s = %v, want %q", k, r[k], want)
		}
	}
	if ts, _ := r["time"].(string); !strings.HasSuffix(ts, "Z") {
		t.Errorf("time must be UTC, got %v", r["time"])
	}
}

func TestRedaction(t *testing.T) {
	read := capture(t, slog.LevelInfo)
	slog.Info("sign-in for alice@example.com with Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlMTIz",
		"password", "hunter2",
		"api_key", "ss_abcdefghijklmnopqrstu",
		"username", "alice",
		"user_id", "u-1",
		"error", errors.New("dial postgres://app:s3cret@db:5432/x failed"),
		"detail", `{"token": "abc123"}`,
	)
	r := read()[0]
	out, _ := json.Marshal(r)
	for _, leak := range []string{"alice", "hunter2", "eyJhbGci", "ss_abcdefghij", "s3cret", "abc123"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("record leaks %q: %s", leak, out)
		}
	}
	if r["user_id"] != "u-1" {
		t.Errorf("IDs must survive redaction: %v", r["user_id"])
	}
	if r["password"] != Redacted || r["username"] != Redacted {
		t.Errorf("sensitive keys must be redacted: %v", r)
	}
}

func TestStdLogBridgeInfersLevelAndComponent(t *testing.T) {
	read := capture(t, slog.LevelInfo)
	log.Printf("[ERROR] Failed to open repository %s", "r1")
	Std("cache").Printf("[CACHE] warning: L2 unavailable, falling back")
	log.Printf("server started on :8080")
	Std("x").Printf("[DEBUG] not shown at info")

	recs := read()
	if len(recs) != 3 {
		t.Fatalf("want 3 records (debug filtered), got %d: %v", len(recs), recs)
	}
	if recs[0]["level"] != "ERROR" || recs[0]["msg"] != "Failed to open repository r1" {
		t.Errorf("tagged error: %v", recs[0])
	}
	if recs[1]["level"] != "WARN" || recs[1]["component"] != "cache" || recs[1]["msg"] != "L2 unavailable, falling back" {
		t.Errorf("component warning: %v", recs[1])
	}
	if recs[2]["level"] != "INFO" {
		t.Errorf("plain line: %v", recs[2])
	}
}

func TestSensitiveKey(t *testing.T) {
	for _, k := range []string{"password", "Authorization", "api-key", "client_secret", "refresh_token", "Email", "client_ip", "session_id"} {
		if !SensitiveKey(k) {
			t.Errorf("%q must be sensitive", k)
		}
	}
	for _, k := range []string{"user_id", "tenant_id", "token_id", "request_id", "artifact", "status", "duration_ms"} {
		if SensitiveKey(k) {
			t.Errorf("%q must not be sensitive", k)
		}
	}
}

func TestParseTraceparent(t *testing.T) {
	tid, pid, flags, ok := ParseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	if !ok || tid != "4bf92f3577b34da6a3ce929d0e0e4736" || pid != "00f067aa0ba902b7" || flags != "01" {
		t.Fatalf("valid header: %v %v %v %v", tid, pid, flags, ok)
	}
	for _, bad := range []string{"", "garbage", "00-00000000000000000000000000000000-00f067aa0ba902b7-01", "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"} {
		if _, _, _, ok := ParseTraceparent(bad); ok {
			t.Errorf("%q must be rejected", bad)
		}
	}
}
