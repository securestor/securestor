package embedded

import (
	"testing"

	"github.com/google/uuid"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"1.2.0", "1.10.0", -1},
		{"2.0.0", "1.9.9", 1},
		{"1.0.0-rc1", "1.0.0", -1},
		{"v1.0.0", "1.0.0", 0},
		{"1.0.0+build5", "1.0.0", 0},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestReleaseTransitions(t *testing.T) {
	ok := [][2]string{
		{ReleaseDraft, ReleaseRollingOut},
		{ReleaseRollingOut, ReleasePaused},
		{ReleasePaused, ReleaseRollingOut},
		{ReleaseCompleted, ReleaseRolledBack},
	}
	for _, c := range ok {
		if !canTransition(c[0], c[1]) {
			t.Errorf("expected %s -> %s allowed", c[0], c[1])
		}
	}
	bad := [][2]string{
		{ReleaseDraft, ReleaseCompleted},
		{ReleaseRolledBack, ReleaseRollingOut},
		{ReleaseCompleted, ReleaseRollingOut},
	}
	for _, c := range bad {
		if canTransition(c[0], c[1]) {
			t.Errorf("expected %s -> %s rejected", c[0], c[1])
		}
	}
}

func TestRolloutBucketDeterministicAndBalanced(t *testing.T) {
	id := uuid.New()
	if rolloutBucket("dev-1", id) != rolloutBucket("dev-1", id) {
		t.Fatal("bucket must be deterministic")
	}
	in := 0
	const n = 5000
	for i := 0; i < n; i++ {
		b := rolloutBucket(uuid.NewString(), id)
		if b < 0 || b > 99 {
			t.Fatalf("bucket out of range: %d", b)
		}
		if b < 20 {
			in++
		}
	}
	if in < n*15/100 || in > n*25/100 {
		t.Errorf("20%% rollout selected %d/%d devices", in, n)
	}
}
