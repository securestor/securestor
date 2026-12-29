package conan

import (
	"slices"
	"strings"
	"testing"
)

func TestParseRef(t *testing.T) {
	for in, want := range map[string]Ref{
		"zlib/1.3.1":                     {"zlib", "1.3.1", "", ""},
		"zlib/1.3.1#ab12:cd34#ef":        {"zlib", "1.3.1", "", ""},
		"fmt/11.0+b1@acme/stable#ab12":   {"fmt", "11.0+b1", "acme", "stable"},
		"tool/1.0@acme":                  {"tool", "1.0", "acme", ""},
		" libcurl/cci.20200101:0123abc ": {"libcurl", "cci.20200101", "", ""},
	} {
		if got, ok := ParseRef(in); !ok || got != want {
			t.Errorf("%q = %+v, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "zlib", "zlib/", "/1.0", "../1.0", "zlib/1/2", "zl ib/1", "zlib/1.0@../x", "zlib/1.0@/x", "zlib/\"1"} {
		if got, ok := ParseRef(in); ok {
			t.Errorf("%q is accepted: %+v", in, got)
		}
	}
}

func TestRequiresAndLock(t *testing.T) {
	info := "[settings]\nos=Linux\n[requires]\nzlib/1.3.Z\nopenssl/3.0.8#ab:cd\nbzip2/1.0.8@acme/stable\n\n[options]\nzlib/9.9\n"
	refs := Requires(info)
	if want := []Ref{{"openssl", "3.0.8", "", ""}, {"bzip2", "1.0.8", "acme", "stable"}}; !slices.Equal(refs, want) {
		t.Fatalf("requires = %+v", refs)
	}
	if lock := string(Lock(refs)); !strings.Contains(lock, `"openssl/3.0.8"`) || !strings.Contains(lock, `"bzip2/1.0.8@acme/stable"`) {
		t.Errorf("lock = %s", lock)
	}
}

func TestCPEs(t *testing.T) {
	for in, want := range map[string]string{
		"libcurl/7.68.0":  "cpe:2.3:a:haxx:curl:7.68.0:*:*:*:*:*:*:*",
		"mbedtls/2.16.0":  "cpe:2.3:a:arm:mbed_tls:2.16.0:*:*:*:*:*:*:*",
		"cryptopp/8.2+b1": `cpe:2.3:a:cryptopp:crypto\+\+:8.2\+b1:*:*:*:*:*:*:*`,
	} {
		r, _ := ParseRef(in)
		if got := r.CPEs(); !slices.Contains(got, want) {
			t.Errorf("%s = %v", in, got)
		}
	}
	if got := (Ref{Name: "ours", Version: "1"}).CPEs(); got != nil {
		t.Errorf("unknown library = %v", got)
	}
	for name, list := range cpeIndex {
		seen := map[vendorProduct]bool{}
		for _, n := range list {
			if n.vendor == "" || n.product == "" || seen[n] {
				t.Errorf("%s: bad name %+v", name, n)
			}
			seen[n] = true
		}
	}
}
