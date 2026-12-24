package security

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// lookupIP is replaced in tests.
var lookupIP = net.LookupIP

// SSRFProtection provides protection against Server-Side Request Forgery attacks
type SSRFProtection struct {
	allowedDomains []string
	blockedCIDRs   []*net.IPNet
	allowPrivate   bool // Allow requests to private IPs (for dev/testing)
}

// SSRFConfig configures SSRF protection
type SSRFConfig struct {
	AllowedDomains []string // Whitelist of allowed domains (e.g., ["npmjs.com", "pypi.org"])
	AllowPrivate   bool     // Allow private IPs (default: false for production)
}

// NewSSRFProtection creates a new SSRF protection service
func NewSSRFProtection(config SSRFConfig) *SSRFProtection {
	// Define blocked IP ranges (private and special-use)
	blockedRanges := []string{
		// Private IPv4 ranges
		"10.0.0.0/8",     // RFC1918: Private Class A
		"172.16.0.0/12",  // RFC1918: Private Class B
		"192.168.0.0/16", // RFC1918: Private Class C

		// Loopback and local
		"127.0.0.0/8", // RFC1122: Loopback
		"0.0.0.0/8",   // RFC1122: Current network

		// Link-local
		"169.254.0.0/16", // RFC3927: Link-local (APIPA)

		// Special-use
		"224.0.0.0/4",        // RFC5771: Multicast
		"240.0.0.0/4",        // RFC6890: Reserved
		"255.255.255.255/32", // Broadcast
		"100.64.0.0/10",      // RFC6598: Shared Address Space (Carrier-grade NAT)
		"192.0.0.0/24",       // RFC6890: IETF Protocol Assignments
		"192.0.2.0/24",       // RFC5737: Documentation (TEST-NET-1)
		"198.51.100.0/24",    // RFC5737: Documentation (TEST-NET-2)
		"203.0.113.0/24",     // RFC5737: Documentation (TEST-NET-3)
		"198.18.0.0/15",      // RFC2544: Benchmarking

		// IPv4-mapped IPv6 addresses are checked against the IPv4 ranges above.
		// IPv6 ranges
		"::1/128",       // RFC4291: Loopback
		"::/128",        // RFC4291: Unspecified
		"fe80::/10",     // RFC4291: Link-local unicast
		"fc00::/7",      // RFC4193: Unique local unicast
		"ff00::/8",      // RFC4291: Multicast
		"2001:db8::/32", // RFC3849: Documentation
	}

	var cidrs []*net.IPNet
	for _, r := range blockedRanges {
		_, cidr, _ := net.ParseCIDR(r)
		if cidr != nil {
			cidrs = append(cidrs, cidr)
		}
	}

	return &SSRFProtection{
		allowedDomains: config.AllowedDomains,
		blockedCIDRs:   cidrs,
		allowPrivate:   config.AllowPrivate,
	}
}

// ValidateURL validates a URL for SSRF protection
// Returns an error if the URL is potentially dangerous
func (sp *SSRFProtection) ValidateURL(rawURL string) error {
	// Parse URL
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}

	// Only allow HTTP/HTTPS schemes
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme: %s (only http/https allowed)", u.Scheme)
	}

	// Check for potentially dangerous schemes in URL (defense in depth)
	lowerURL := strings.ToLower(rawURL)
	dangerousSchemes := []string{"file://", "ftp://", "gopher://", "dict://", "ldap://", "tftp://", "jar://"}
	for _, scheme := range dangerousSchemes {
		if strings.Contains(lowerURL, scheme) {
			return fmt.Errorf("potentially dangerous scheme detected")
		}
	}

	hostname := u.Hostname()

	// Check domain allowlist (if configured)
	if len(sp.allowedDomains) > 0 {
		allowed := false
		for _, domain := range sp.allowedDomains {
			if hostname == domain || strings.HasSuffix(hostname, "."+domain) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("domain not in allowlist: %s", hostname)
		}
	}

	// Check for cloud metadata endpoints BEFORE DNS resolution
	if sp.isCloudMetadataEndpoint(hostname) {
		return fmt.Errorf("access to cloud metadata endpoint blocked: %s", hostname)
	}

	// Check for internal domain names
	if sp.isInternalDomain(hostname) {
		return fmt.Errorf("access to internal domain blocked: %s", hostname)
	}

	// Validate port (if specified)
	port := u.Port()
	if port != "" {
		if err := sp.validatePort(port); err != nil {
			return err
		}
	}

	// Resolve hostname to IP addresses
	ips, err := lookupIP(hostname)
	if err != nil {
		return fmt.Errorf("failed to resolve hostname: %w", err)
	}

	if len(ips) == 0 {
		return fmt.Errorf("no IP addresses found for hostname: %s", hostname)
	}

	// Check all resolved IPs against blocked ranges
	for _, ip := range ips {
		if err := sp.validateIP(ip, hostname); err != nil {
			return err
		}
	}

	// How many addresses there are says nothing: large registries publish a dozen
	// (registry.npmjs.org), and each one was checked above.
	return nil
}

// validateIP checks if an IP address is blocked
func (sp *SSRFProtection) validateIP(ip net.IP, hostname string) error {
	// Skip private IP check if explicitly allowed (dev mode)
	if sp.allowPrivate {
		return nil
	}

	// Check against blocked CIDR ranges
	for _, cidr := range sp.blockedCIDRs {
		if cidr.Contains(ip) {
			return fmt.Errorf("blocked IP address: %s resolves to %s (falls in blocked range %s)",
				hostname, ip.String(), cidr.String())
		}
	}

	return nil
}

// isCloudMetadataEndpoint checks for known cloud metadata endpoints
func (sp *SSRFProtection) isCloudMetadataEndpoint(hostname string) bool {
	hostname = strings.ToLower(hostname)

	metadataEndpoints := []string{
		"169.254.169.254",          // AWS, Azure, GCP metadata service
		"metadata.google.internal", // GCP metadata (DNS name)
		"metadata.azure.com",       // Azure Instance Metadata Service (IMDS)
		"metadata.internal",        // Generic
		"169.254.170.2",            // AWS ECS container metadata
		"fd00:ec2::254",            // AWS IPv6 metadata
	}

	for _, endpoint := range metadataEndpoints {
		if hostname == endpoint || strings.HasSuffix(hostname, endpoint) {
			return true
		}
	}

	// Check for AWS metadata version 2 endpoint formats
	if strings.Contains(hostname, "metadata") && strings.Contains(hostname, "amazonaws") {
		return true
	}

	return false
}

// isInternalDomain checks for internal/private domain names
func (sp *SSRFProtection) isInternalDomain(hostname string) bool {
	hostname = strings.ToLower(hostname)

	internalSuffixes := []string{
		".local",
		".localhost",
		".internal",
		".corp",
		".lan",
		".intranet",
	}

	for _, suffix := range internalSuffixes {
		if strings.HasSuffix(hostname, suffix) {
			return true
		}
	}

	// Check for localhost variants
	if hostname == "localhost" ||
		hostname == "localhost.localdomain" ||
		strings.HasPrefix(hostname, "localhost.") {
		return true
	}

	return false
}

// validatePort checks if a port is allowed
func (sp *SSRFProtection) validatePort(port string) error {
	// Block commonly dangerous ports
	dangerousPorts := map[string]string{
		"21":    "FTP",
		"22":    "SSH",
		"23":    "Telnet",
		"25":    "SMTP",
		"110":   "POP3",
		"143":   "IMAP",
		"3306":  "MySQL",
		"5432":  "PostgreSQL",
		"6379":  "Redis",
		"27017": "MongoDB",
		"9200":  "Elasticsearch",
		"5984":  "CouchDB",
		"11211": "Memcached",
	}

	if service, isDangerous := dangerousPorts[port]; isDangerous {
		return fmt.Errorf("access to port %s (%s) is blocked", port, service)
	}

	return nil
}

// IsPrivateIP checks if an IP is in a private range (helper function)
func IsPrivateIP(ip net.IP) bool {
	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}

	for _, r := range privateRanges {
		_, cidr, _ := net.ParseCIDR(r)
		if cidr != nil && cidr.Contains(ip) {
			return true
		}
	}

	return false
}

// GetAllowedDomains returns the list of allowed domains
func (sp *SSRFProtection) GetAllowedDomains() []string {
	return sp.allowedDomains
}

// AddAllowedDomain adds a domain to the allowlist
func (sp *SSRFProtection) AddAllowedDomain(domain string) {
	sp.allowedDomains = append(sp.allowedDomains, strings.ToLower(domain))
}

// RemoveAllowedDomain removes a domain from the allowlist
func (sp *SSRFProtection) RemoveAllowedDomain(domain string) {
	domain = strings.ToLower(domain)
	for i, d := range sp.allowedDomains {
		if d == domain {
			sp.allowedDomains = append(sp.allowedDomains[:i], sp.allowedDomains[i+1:]...)
			break
		}
	}
}
