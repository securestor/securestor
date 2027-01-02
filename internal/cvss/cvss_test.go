package cvss

import "testing"

const (
	v2  = "AV:N/AC:M/Au:N/C:C/I:C/A:C"
	v30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	v31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
	low = "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N"
	v40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
)

// The scores are those of FIRST's calculators.
func TestScore(t *testing.T) {
	for vector, want := range map[string]float64{
		v2: 9.3, "(" + v2 + ")": 9.3, v30: 9.8, v31: 10, v40: 9.3, " " + v31 + " ": 10,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H": 9.1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
		"": 0, "high": 0, "7.5": 0, "CVSS:3.1/AV:N": 0, "CVSS:5.0/AV:N": 0,
	} {
		if got := Score(vector); got != want {
			t.Errorf("%q: %v, want %v", vector, got, want)
		}
	}
}

func TestBest(t *testing.T) {
	for _, tt := range []struct {
		vectors []string
		want    float64
	}{
		{nil, 0}, {[]string{"", "x"}, 0},
		{[]string{v2, v40, low, v30}, 9.8}, // version 3 first, and of it the highest
		{[]string{v2, v40}, 9.3}, {[]string{"CVSS:3.1/broken", v40}, 9.3}, {[]string{v40, low}, Score(low)},
	} {
		if got := Best(tt.vectors...); got != tt.want {
			t.Errorf("%v: %v, want %v", tt.vectors, got, tt.want)
		}
	}
}

func TestSeverity(t *testing.T) {
	for score, want := range map[float64]string{0: "", 0.1: "LOW", 3.9: "LOW", 4: "MEDIUM", 6.9: "MEDIUM", 7: "HIGH", 8.9: "HIGH", 9: "CRITICAL", 10: "CRITICAL"} {
		if got := Severity(score); got != want {
			t.Errorf("%v: %q, want %q", score, got, want)
		}
	}
}
