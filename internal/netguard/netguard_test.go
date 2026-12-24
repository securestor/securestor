package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCheckIP(t *testing.T) {
	p := Parse("")
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "169.254.169.254", "192.168.1.1", "::1", "fd00::1", "::ffff:127.0.0.1", "100.64.0.1", "0.0.0.0"} {
		if err := p.CheckIP(net.ParseIP(s)); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700::1111"} {
		if err := p.CheckIP(net.ParseIP(s)); err != nil {
			t.Errorf("%s blocked: %v", s, err)
		}
	}
	allow := Parse("10.0.0.0/8, 192.168.1.5, idp.corp.example")
	if allow.CheckIP(net.ParseIP("10.9.9.9")) != nil || allow.CheckIP(net.ParseIP("192.168.1.5")) != nil {
		t.Fatal("allowed ranges refused")
	}
	if allow.CheckIP(net.ParseIP("192.168.1.6")) == nil || allow.CheckIP(net.ParseIP("169.254.169.254")) == nil {
		t.Fatal("allow list too broad")
	}
	if !allow.hostAllowed("IDP.corp.example.") || allow.hostAllowed("other.example") {
		t.Fatal("host allow list")
	}
	if Parse("all").CheckIP(net.ParseIP("127.0.0.1")) != nil {
		t.Fatal(`"all" should turn the guard off`)
	}
}

func TestHTTPClientRefusesLoopbackAndRedirectsToIt(t *testing.T) {
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("secret")) }))
	defer inner.Close()

	c := Parse("").HTTPClient(5 * time.Second)
	if _, err := c.Get(inner.URL); !errors.Is(err, ErrBlocked) {
		t.Fatalf("loopback reached: %v", err)
	}
	// A name that resolves to loopback is refused at dial time too
	port := inner.Listener.Addr().(*net.TCPAddr).Port
	if _, err := c.Get(fmt.Sprintf("http://localhost:%d", port)); err == nil {
		t.Fatal("localhost reached")
	}
	// With the operator's allow list it works
	ok := Parse("127.0.0.1").HTTPClient(5 * time.Second)
	resp, err := ok.Get(inner.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestPinSMTP(t *testing.T) {
	p := Parse("")
	ctx := context.Background()
	if _, err := p.PinSMTP(ctx, "127.0.0.1", 587); !errors.Is(err, ErrBlocked) {
		t.Fatalf("loopback SMTP allowed: %v", err)
	}
	if _, err := p.PinSMTP(ctx, "8.8.8.8", 6379); err == nil {
		t.Fatal("non-SMTP port allowed")
	}
	got, err := p.PinSMTP(ctx, "8.8.8.8", 587)
	if err != nil || got != "8.8.8.8" {
		t.Fatalf("public SMTP host refused: %q %v", got, err)
	}
}
