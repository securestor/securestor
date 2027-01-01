package scanner

import (
	"context"
	"errors"
	"testing"
)

func TestLimitsGoWithEveryJob(t *testing.T) {
	f := &fakeRemote{result: &JobResult{Results: []*ScanResult{{ScannerName: "Trivy"}}}}
	sm := useFake(t, f)
	want := Limits{Confined: true, Offline: true}
	if _, err := sm.ScanWithAll(WithLimits(context.Background(), want), "/x/a.jar", "generic", map[string]interface{}{}); err != nil {
		t.Fatal(err)
	}
	if f.job.Limits != want {
		t.Errorf("sent %+v", f.job.Limits)
	}
}

func TestOnlinePrograms(t *testing.T) {
	t.Setenv("SCAN_VERIFY_SECRETS", "true")
	for _, c := range []struct {
		l         Limits
		osv, cdxg bool
	}{{Limits{}, true, true}, {Limits{Confined: true}, true, false}, {Limits{Offline: true}, false, false}, {Limits{true, true}, false, false}} {
		if c.l.Online("osv-scanner") != c.osv || c.l.Online("cdxgen") != c.cdxg || c.l.Online("trivy") {
			t.Errorf("%+v: wrong", c.l)
		}
		if c.l != (Limits{}) && c.l.Online("trufflehog") {
			t.Errorf("%+v: secrets would be tried at their provider", c.l)
		}
	}
}

func TestOfflineScansDoNotAskOSV(t *testing.T) {
	s := NewOSVScanner()
	_, err := s.Scan(WithLimits(context.Background(), Limits{Offline: true}), "/x/package-lock.json", "npm")
	if !errors.Is(err, errOffline) {
		t.Errorf("got %v", err)
	}
}
