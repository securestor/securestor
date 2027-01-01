package scanner

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMatchSBOMInWorker(t *testing.T) {
	f := &fakeRemote{}
	useFake(t, f)
	ctx := context.Background()
	built := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, status := range []*WorkerStatus{nil, {GrypeReady: true, GrypeBuilt: built}} { // none, and one of an older version
		f.status = status
		if _, ok := SBOMDataBuilt(); ok {
			t.Errorf("ready with %+v", status)
		}
		if _, err := MatchSBOM(ctx, []byte("{}")); !errors.Is(err, ErrMatchUnavailable) || f.job != nil {
			t.Errorf("with %+v: %v", status, err)
		}
	}

	f.status = &WorkerStatus{GrypeReady: true, GrypeBuilt: built, MatchSBOM: true}
	if got, ok := SBOMDataBuilt(); !ok || !got.Equal(built) {
		t.Errorf("data built %v %v", got, ok)
	}
	f.result = &JobResult{Results: []*ScanResult{{Vulnerabilities: []Vulnerability{{ID: "CVE-1"}}}}}
	got, err := MatchSBOM(ctx, []byte("{}"))
	if err != nil || len(got) != 1 || f.job.Kind != JobMatchSBOM || len(f.files) != 1 || !f.status.Capabilities()[f.job.Needs[0]] {
		t.Errorf("%v, %v, job %+v", got, err, f.job)
	}
	// "nothing found" must not be read from an answer without a result
	for _, res := range []*JobResult{{}, {Results: []*ScanResult{nil}}, {Error: "failed"}} {
		f.result = res
		if _, err := MatchSBOM(ctx, []byte("{}")); err == nil {
			t.Errorf("accepted %+v", res)
		}
	}
}

func TestDeclaredSBOM(t *testing.T) {
	res := &ScanResult{}
	declareSBOM(res, nil)
	if got := DeclaredSBOM([]*ScanResult{nil, res}); got != "" || res.Metadata != nil {
		t.Errorf("nothing declared: %q, %v", got, res.Metadata)
	}
	declareSBOM(res, []byte("{}"))
	if got := DeclaredSBOM([]*ScanResult{nil, {}, res}); got != "{}" {
		t.Errorf("declared: %q", got)
	}
	large := &ScanResult{}
	declareSBOM(large, make([]byte, maxDeclaredSBOM+1))
	if got := DeclaredSBOM([]*ScanResult{large}); got != "" {
		t.Error("a document over the limit was kept")
	}
}
