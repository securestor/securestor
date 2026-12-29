// Package auditforward copies audit events to an external collector (a SIEM
// or log server) as they are written. The copy lives outside SecureStor's
// database, so someone who gains database access cannot quietly remove
// recent entries: the collector already has them.
//
// Configuration:
//
//	AUDIT_FORWARD_SYSLOG   tls://host:6514 | tcp://host:514 | udp://host:514 (empty: off)
//	AUDIT_FORWARD_CA_FILE  CA bundle for tls:// (default: system roots)
//	AUDIT_FORWARD_APPNAME  syslog APP-NAME (default: securestor)
//
// Messages are RFC 5424 with the event as JSON in the message part, framed
// with octet counting over TCP/TLS (RFC 6587/5425). Delivery is asynchronous
// through a bounded queue; when the collector is unreachable events are
// retried with backoff and, if the queue fills, dropped and counted.
package auditforward

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/securestor/securestor/internal/leaked"
)

// Forwarder sends events to a syslog collector. A nil *Forwarder is valid and
// does nothing.
type Forwarder struct {
	network  string // udp, tcp, tls
	addr     string
	tlsConf  *tls.Config
	appName  string
	hostname string
	queue    chan []byte
	dropped  atomic.Int64
	sent     atomic.Int64
	dial     func() (net.Conn, error)
}

const queueSize = 10000

// FromEnv builds a Forwarder from the environment; nil when not configured.
func FromEnv(lookup func(key, fallback string) string) (*Forwarder, error) {
	target := strings.TrimSpace(lookup("AUDIT_FORWARD_SYSLOG", ""))
	if target == "" {
		return nil, nil
	}
	return New(target, lookup("AUDIT_FORWARD_CA_FILE", ""), lookup("AUDIT_FORWARD_APPNAME", "securestor"))
}

// New creates and starts a Forwarder for target (scheme://host:port).
func New(target, caFile, appName string) (*Forwarder, error) {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("AUDIT_FORWARD_SYSLOG must look like tls://host:6514, got %q", target)
	}
	f := &Forwarder{addr: u.Host, appName: appName, queue: make(chan []byte, queueSize)}
	f.hostname, _ = os.Hostname()
	if f.hostname == "" {
		f.hostname = "-"
	}
	switch u.Scheme {
	case "udp", "tcp":
		f.network = u.Scheme
	case "tls", "tcp+tls":
		f.network = "tls"
		f.tlsConf = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()}
		if caFile != "" {
			pem, err := os.ReadFile(caFile)
			if err != nil {
				return nil, fmt.Errorf("AUDIT_FORWARD_CA_FILE: %w", err)
			}
			if err := leaked.Certificates(pem); err != nil {
				return nil, fmt.Errorf("AUDIT_FORWARD_CA_FILE: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("AUDIT_FORWARD_CA_FILE has no certificates")
			}
			f.tlsConf.RootCAs = pool
		}
	default:
		return nil, fmt.Errorf("AUDIT_FORWARD_SYSLOG scheme must be tls, tcp or udp, got %q", u.Scheme)
	}
	f.dial = func() (net.Conn, error) {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		if f.network == "tls" {
			return tls.DialWithDialer(d, "tcp", f.addr, f.tlsConf)
		}
		return d.Dial(f.network, f.addr)
	}
	go f.run()
	return f, nil
}

// Forward queues one event. It never blocks the caller.
func (f *Forwarder) Forward(event interface{}) {
	if f == nil {
		return
	}
	body, err := json.Marshal(event)
	if err != nil {
		return
	}
	select {
	case f.queue <- f.format(body, time.Now()):
	default:
		if n := f.dropped.Add(1); n == 1 || n%1000 == 0 {
			slog.Warn("audit forward queue full, events dropped", "component", "auditforward", "dropped_total", n)
		}
	}
}

// Stats returns how many events were sent and dropped.
func (f *Forwarder) Stats() (sent, dropped int64) {
	if f == nil {
		return 0, 0
	}
	return f.sent.Load(), f.dropped.Load()
}

// format builds an RFC 5424 message: facility security/authorization (10),
// severity notice (5) -> PRI 85.
func (f *Forwarder) format(body []byte, now time.Time) []byte {
	return []byte(fmt.Sprintf("<85>1 %s %s %s - audit - %s",
		now.UTC().Format(time.RFC3339Nano), f.hostname, f.appName, body))
}

func (f *Forwarder) run() {
	var conn net.Conn
	backoff := time.Second
	for msg := range f.queue {
		for {
			if conn == nil {
				c, err := f.dial()
				if err != nil {
					slog.Warn("audit forward target unreachable, retrying", "component", "auditforward",
						"addr", f.addr, "retry_in", backoff.String(), "error", err)
					time.Sleep(backoff)
					if backoff < time.Minute {
						backoff *= 2
					}
					continue
				}
				conn, backoff = c, time.Second
			}
			frame := msg
			if f.network != "udp" {
				frame = append([]byte(fmt.Sprintf("%d ", len(msg))), msg...)
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write(frame); err != nil {
				conn.Close()
				conn = nil
				continue
			}
			f.sent.Add(1)
			break
		}
	}
}
