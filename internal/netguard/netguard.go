// Package netguard limits where the server connects when a tenant supplies
// the destination (SMTP servers, OIDC issuers). It checks the address that
// is actually dialled, after DNS resolution, so a hostname that resolves
// to an internal address (or is re-pointed after a check) cannot reach
// loopback, private networks or the cloud metadata service.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// AllowEnv lists destinations operators trust although they are internal:
// comma-separated CIDRs or host names (an on-premises IdP or mail relay).
// "all" turns the guard off.
const AllowEnv = "OUTBOUND_ALLOW_PRIVATE"

// ErrBlocked is returned for a destination the policy refuses.
var ErrBlocked = errors.New("destination is not allowed: internal, loopback and metadata addresses are blocked (operators can allow one with " + AllowEnv + ")")

var blocked = mustCIDRs(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "64:ff9b::/96", "fc00::/7", "fe80::/10", "ff00::/8",
)

func mustCIDRs(list ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(list))
	for _, s := range list {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// Policy decides which destinations are reachable.
type Policy struct {
	off        bool
	allowNets  []*net.IPNet
	allowHosts map[string]bool
}

// FromEnv reads AllowEnv.
func FromEnv() *Policy { return Parse(os.Getenv(AllowEnv)) }

// Parse builds a policy from an AllowEnv value.
func Parse(value string) *Policy {
	p := &Policy{allowHosts: map[string]bool{}}
	for _, item := range strings.Split(value, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		switch {
		case item == "":
		case item == "all":
			p.off = true
		case strings.Contains(item, "/"):
			if _, n, err := net.ParseCIDR(item); err == nil {
				p.allowNets = append(p.allowNets, n)
			}
		default:
			if ip := net.ParseIP(item); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				p.allowNets = append(p.allowNets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			} else {
				p.allowHosts[strings.TrimSuffix(item, ".")] = true
			}
		}
	}
	return p
}

func (p *Policy) hostAllowed(host string) bool {
	return p.off || p.allowHosts[strings.TrimSuffix(strings.ToLower(host), ".")]
}

// CheckIP refuses internal addresses unless allowed.
func (p *Policy) CheckIP(ip net.IP) error {
	if p.off {
		return nil
	}
	if ip == nil {
		return ErrBlocked
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4 // also catches IPv4-mapped IPv6
	}
	for _, n := range p.allowNets {
		if n.Contains(ip) {
			return nil
		}
	}
	for _, n := range blocked {
		if n.Contains(ip) {
			return fmt.Errorf("%w (%s)", ErrBlocked, ip)
		}
	}
	return nil
}

// Resolve returns host's addresses if every one is allowed.
func (p *Policy) Resolve(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, p.CheckIP(ip)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s has no addresses", host)
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if !p.hostAllowed(host) {
			if err := p.CheckIP(a.IP); err != nil {
				return nil, err
			}
		}
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// DialContext dials addr and refuses the connection if the address it
// actually connects to is not allowed.
func (p *Policy) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if !p.hostAllowed(host) {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			return p.CheckIP(net.ParseIP(h))
		}
	}
	return d.DialContext(ctx, network, addr)
}

// HTTPClient returns a client whose every connection, including redirects,
// goes through DialContext. It ignores proxy settings, which would hide the
// destination.
func (p *Policy) HTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         p.DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConns:        10,
			IdleConnTimeout:     60 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

// SMTPPorts are the ports a tenant's mail server may use.
var SMTPPorts = map[int]bool{25: true, 465: true, 587: true, 2525: true}

// PinSMTP checks a tenant's SMTP host and port and returns the address to
// dial. Dialling that IP (with TLS ServerName set to host) means a later DNS
// change cannot redirect the connection.
func (p *Policy) PinSMTP(ctx context.Context, host string, port int) (string, error) {
	if host == "" {
		return "", errors.New("SMTP host is required")
	}
	if !SMTPPorts[port] && !p.hostAllowed(host) {
		return "", fmt.Errorf("SMTP port %d is not allowed (use 25, 465, 587 or 2525)", port)
	}
	ips, err := p.Resolve(ctx, host)
	if err != nil {
		return "", err
	}
	if p.hostAllowed(host) {
		return host, nil
	}
	return ips[0].String(), nil
}

// HostPort formats a host and port for display in errors.
func HostPort(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }
