package logger

import "testing"

func TestBuildVersionIsTheRelease(t *testing.T) {
	defer func(v string) { version = v }(version)
	version = "1.4.0"
	if got := BuildVersion(); got != "1.4.0" {
		t.Errorf("got %q", got)
	}
}
