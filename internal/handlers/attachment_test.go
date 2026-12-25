package handlers

import "testing"

func TestAttachment(t *testing.T) {
	for name, want := range map[string]string{
		"EPOS_Connect_for_Win_8.8.0.53078.zip": `attachment; filename="EPOS_Connect_for_Win_8.8.0.53078.zip"`,
		"Büro (1)+2.zip":                       `attachment; filename="B_ro (1)+2.zip"; filename*=UTF-8''B%C3%BCro%20%281%29%2B2.zip`,
		"a\"\r\nX: y.zip":                      `attachment; filename="a___X: y.zip"; filename*=UTF-8''a%22%0D%0AX%3A%20y.zip`,
	} {
		got := attachment(name)
		if got != want {
			t.Errorf("%q: %s, want %s", name, got, want)
		}
	}
}
