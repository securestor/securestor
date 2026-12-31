package registry

import (
	"context"
	"errors"
	"testing"
)

func TestSQLBackendUnwrapsVirtual(t *testing.T) {
	sb := &SQLBackend{}
	for _, backend := range []Backend{sb, WithVirtual(sb)} {
		s := &Service{Backend: backend}
		if got, ok := s.sqlBackend(); !ok || got != sb {
			t.Fatalf("sqlBackend() = %v, %v; want %v, true", got, ok, sb)
		}
	}
}

func TestMaintenanceJobsNeedSQLBackend(t *testing.T) {
	s := &Service{Backend: &memBackend{}}
	ctx := context.Background()
	if n, err := s.RecordEncryption(ctx); n != 0 || !errors.Is(err, errNoSQLBackend) {
		t.Fatalf("RecordEncryption() = %d, %v", n, err)
	}
	if result, err := s.BackfillReferrerSubjects(ctx); result.State != "incomplete" || !errors.Is(err, errNoSQLBackend) {
		t.Fatalf("BackfillReferrerSubjects() = %+v, %v", result, err)
	}
}
