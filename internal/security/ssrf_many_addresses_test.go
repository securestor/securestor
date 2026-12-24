package security

import (
	"net"
	"testing"
)

// registry.npmjs.org has a dozen addresses. Their number is no reason to refuse a host, but
// one private address among them is.
func TestValidateURLHostWithManyAddresses(t *testing.T) {
	var ips []net.IP
	for i := range 12 {
		ips = append(ips, net.IPv4(104, 16, 0, byte(i+1)))
	}
	defer func(f func(string) ([]net.IP, error)) { lookupIP = f }(lookupIP)
	lookupIP = func(string) ([]net.IP, error) { return ips, nil }
	sp := NewSSRFProtection(SSRFConfig{})
	if err := sp.ValidateURL("https://registry.npmjs.org/"); err != nil {
		t.Errorf("twelve public addresses refused: %v", err)
	}
	ips = append(ips, net.IPv4(10, 0, 0, 1))
	if sp.ValidateURL("https://registry.npmjs.org/") == nil {
		t.Error("a private address among many accepted")
	}
}
