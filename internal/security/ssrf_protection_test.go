package security

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewSSRFProtection(t *testing.T) {
	config := SSRFConfig{
		AllowedDomains: []string{"example.com", "test.org"},
		AllowPrivate:   false,
	}

	protection := NewSSRFProtection(config)
	assert.NotNil(t, protection)
	assert.Equal(t, 2, len(protection.allowedDomains))
	assert.False(t, protection.allowPrivate)
	assert.Greater(t, len(protection.blockedCIDRs), 0, "Should have blocked CIDR ranges")
}

func TestValidateURL_BlockedSchemes(t *testing.T) {
	protection := NewSSRFProtection(SSRFConfig{
		AllowedDomains: nil,
		AllowPrivate:   false,
	})

	blockedURLs := []string{
		"file:///etc/passwd",
		"ftp://internal.server/data",
		"gopher://localhost:70",
		"dict://localhost:11211/stats",
	}

	for _, url := range blockedURLs {
		t.Run(url, func(t *testing.T) {
			err := protection.ValidateURL(url)
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "scheme")
		})
	}
}

func TestValidateURL_InvalidURL(t *testing.T) {
	protection := NewSSRFProtection(SSRFConfig{})

	err := protection.ValidateURL("not a url")
	assert.Error(t, err)
}

func TestValidateURL_DomainAllowlist(t *testing.T) {
	protection := NewSSRFProtection(SSRFConfig{
		AllowedDomains: []string{"allowed.com", "trusted.org"},
		AllowPrivate:   false,
	})

	err := protection.ValidateURL("https://evil.com")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "not in allowlist")
}

func TestValidateURL_IPAddressRanges(t *testing.T) {
	protection := NewSSRFProtection(SSRFConfig{})

	tests := []struct {
		name    string
		url     string
		blocked bool
	}{
		{"public IPv4", "https://151.101.128.223/", false},
		{"mapped public IPv4", "https://[::ffff:151.101.128.223]/", false},
		{"private IPv4", "http://192.168.1.1/", true},
		{"mapped private IPv4", "http://[::ffff:192.168.1.1]/", true},
		{"mapped loopback IPv4", "http://[::ffff:127.0.0.1]/", true},
		{"public IPv6", "https://[2606:4700:4700::1111]/", false},
		{"private IPv6", "http://[fd00::1]/", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := protection.ValidateURL(tt.url)
			if tt.blocked {
				require.ErrorContains(t, err, "blocked IP address")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestIsCloudMetadataEndpoint(t *testing.T) {
	protection := NewSSRFProtection(SSRFConfig{})

	tests := []struct {
		hostname string
		expected bool
	}{
		{"169.254.169.254", true},
		{"metadata.google.internal", true},
		{"metadata.azure.com", true},
		{"metadata.internal", true},
		{"169.254.170.2", true},
		{"example.com", false},
		{"google.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.hostname, func(t *testing.T) {
			result := protection.isCloudMetadataEndpoint(tt.hostname)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestIsInternalDomain(t *testing.T) {
	protection := NewSSRFProtection(SSRFConfig{})

	tests := []struct {
		hostname string
		expected bool
	}{
		{"localhost", true},
		{"test.local", true},
		{"app.internal", true},
		{"server.corp", true},
		{"device.lan", true},
		{"service.intranet", true},
		{"localhost.localdomain", true},
		{"example.com", false},
		{"google.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.hostname, func(t *testing.T) {
			result := protection.isInternalDomain(tt.hostname)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestValidatePort(t *testing.T) {
	protection := NewSSRFProtection(SSRFConfig{})

	dangerousPorts := []string{"22", "3306", "6379", "27017", "5432"}
	safePorts := []string{"80", "443", "8080", "3000"}

	for _, port := range dangerousPorts {
		t.Run("blocked_"+port, func(t *testing.T) {
			err := protection.validatePort(port)
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "blocked")
		})
	}

	for _, port := range safePorts {
		t.Run("allowed_"+port, func(t *testing.T) {
			err := protection.validatePort(port)
			assert.NoError(t, err)
		})
	}
}

func TestIsPrivateIP(t *testing.T) {
	tests := []struct {
		ip       string
		expected bool
	}{
		{"10.0.0.1", true},
		{"192.168.1.1", true},
		{"172.16.0.1", true},
		{"127.0.0.1", true},
		{"169.254.169.254", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
	}

	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			require.NotNil(t, ip)
			result := IsPrivateIP(ip)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestAddRemoveAllowedDomain(t *testing.T) {
	protection := NewSSRFProtection(SSRFConfig{
		AllowedDomains: []string{"example.com"},
	})

	assert.Equal(t, 1, len(protection.GetAllowedDomains()))

	protection.AddAllowedDomain("test.com")
	assert.Equal(t, 2, len(protection.GetAllowedDomains()))
	assert.Contains(t, protection.GetAllowedDomains(), "test.com")

	protection.RemoveAllowedDomain("test.com")
	assert.Equal(t, 1, len(protection.GetAllowedDomains()))
	assert.NotContains(t, protection.GetAllowedDomains(), "test.com")
}

func TestValidateURL_CloudMetadataBlocked(t *testing.T) {
	protection := NewSSRFProtection(SSRFConfig{
		AllowPrivate: false,
	})

	metadataURLs := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://169.254.170.2/v2/credentials/",
	}

	for _, url := range metadataURLs {
		t.Run(url, func(t *testing.T) {
			err := protection.ValidateURL(url)
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "metadata")
		})
	}
}

func TestValidateURL_InternalDomainBlocked(t *testing.T) {
	protection := NewSSRFProtection(SSRFConfig{
		AllowPrivate: false,
	})

	internalURLs := []string{
		"http://localhost/admin",
		"http://test.local/config",
		"http://server.internal/api",
	}

	for _, url := range internalURLs {
		t.Run(url, func(t *testing.T) {
			err := protection.ValidateURL(url)
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "internal")
		})
	}
}
