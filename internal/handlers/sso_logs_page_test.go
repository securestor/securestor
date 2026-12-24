package handlers

import "testing"

func TestSSOLogsPage(t *testing.T) {
	cases := []struct {
		limit, offset         string
		wantLimit, wantOffset int
	}{
		{"", "", 100, 0},
		{"25", "50", 25, 50},
		{"0", "-1", 100, 0},
		{"5000", "abc", 100, 0},
		{"1000", "0", 1000, 0},
	}
	for _, tc := range cases {
		l, o := ssoLogsPage(tc.limit, tc.offset)
		if l != tc.wantLimit || o != tc.wantOffset {
			t.Errorf("ssoLogsPage(%q, %q) = %d, %d; want %d, %d", tc.limit, tc.offset, l, o, tc.wantLimit, tc.wantOffset)
		}
	}
}
