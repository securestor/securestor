package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"

	"github.com/securestor/securestor/internal/middleware"
)

type wsEnv struct {
	url  string
	auth *middleware.JWTAuth
	hub  *Hub
}

func newWSEnv(t *testing.T) *wsEnv {
	t.Helper()
	return newWSReplica(t, middleware.NewJWTAuth(), nil)
}

// newWSReplica starts one API replica's WebSocket endpoint; replicas built
// with the same bus share events.
func newWSReplica(t *testing.T, auth *middleware.JWTAuth, bus *redis.Client) *wsEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	hub := NewHub(bus)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go hub.Run(ctx)

	s := &Server{
		wsHub:        hub,
		ginJWTAuth:   middleware.NewGinJWTAuth(auth),
		originPolicy: middleware.NewOriginPolicy(false, []string{"https://console.example"}, nil),
	}
	r := gin.New()
	r.GET("/ws/updates", s.handleWebSocket)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return &wsEnv{url: "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/updates", auth: auth, hub: hub}
}

func (e *wsEnv) token(t *testing.T, tenant uuid.UUID) string {
	t.Helper()
	tok, err := e.auth.GenerateToken(uuid.New(), tenant, "alice", "alice@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (e *wsEnv) dial(token, origin string) (*websocket.Conn, *http.Response, error) {
	d := websocket.Dialer{Subprotocols: []string{wsSubprotocol}}
	if token != "" {
		d.Subprotocols = append(d.Subprotocols, wsBearerPrefix+token)
	}
	h := http.Header{}
	if origin != "" {
		h.Set("Origin", origin)
	}
	return d.Dial(e.url, h)
}

func TestWebSocketRejectsUnauthenticated(t *testing.T) {
	e := newWSEnv(t)

	for name, token := range map[string]string{"no token": "", "garbage token": "not-a-jwt"} {
		conn, resp, err := e.dial(token, "")
		if err == nil {
			conn.Close()
			t.Fatalf("%s: connection must be refused", name)
		}
		if resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: want 401, got %v", name, resp)
		}
	}
}

func TestWebSocketChecksOrigin(t *testing.T) {
	e := newWSEnv(t)
	tok := e.token(t, uuid.New())

	conn, resp, err := e.dial(tok, "https://attacker.example")
	if err == nil {
		conn.Close()
		t.Fatal("foreign origin must be refused")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403, got %v", resp)
	}

	conn, _, err = e.dial(tok, "https://console.example")
	if err != nil {
		t.Fatalf("allowed origin refused: %v", err)
	}
	if conn.Subprotocol() != wsSubprotocol {
		t.Fatalf("subprotocol = %q", conn.Subprotocol())
	}
	conn.Close()
}

func TestWebSocketAcceptsBearerHeader(t *testing.T) {
	e := newWSEnv(t)
	h := http.Header{"Authorization": []string{"Bearer " + e.token(t, uuid.New())}}
	conn, _, err := websocket.DefaultDialer.Dial(e.url, h)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestWebSocketBroadcastIsTenantScoped(t *testing.T) {
	e := newWSEnv(t)
	tenantA, tenantB := uuid.New(), uuid.New()

	a, _, err := e.dial(e.token(t, tenantA), "")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, _, err := e.dial(e.token(t, tenantB), "")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	deadline := time.Now().Add(2 * time.Second)
	for e.hub.GetClientCount() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("clients did not register")
		}
		time.Sleep(10 * time.Millisecond)
	}

	e.hub.Broadcast(tenantA, "artifact", "created", map[string]string{"name": "secret-a"})

	a.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, msg, err := a.ReadMessage()
	if err != nil || !strings.Contains(string(msg), "secret-a") {
		t.Fatalf("tenant A should receive its event: %v %q", err, msg)
	}

	b.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, msg, err := b.ReadMessage(); err == nil {
		t.Fatalf("tenant B received another tenant's event: %q", msg)
	}
}

func TestWebsocketToken(t *testing.T) {
	cases := []struct {
		name       string
		header     http.Header
		want       string
		fromCookie bool
	}{
		{"none", http.Header{}, "", false},
		{"authorization", http.Header{"Authorization": {"Bearer abc"}}, "abc", false},
		{"subprotocol", http.Header{"Sec-Websocket-Protocol": {"securestor.v1, bearer.xyz"}}, "xyz", false},
		{"basic auth ignored", http.Header{"Authorization": {"Basic abc"}}, "", false},
		{"session cookie", http.Header{"Cookie": {"securestor_session=ck"}}, "ck", true},
		{"header wins over cookie", http.Header{"Authorization": {"Bearer abc"}, "Cookie": {"securestor_session=ck"}}, "abc", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "/ws/updates", nil)
		r.Header = c.header
		if got, fromCookie := websocketToken(r); got != c.want || fromCookie != c.fromCookie {
			t.Errorf("%s: got %q (cookie %v), want %q (cookie %v)", c.name, got, fromCookie, c.want, c.fromCookie)
		}
	}
}

func waitClients(t *testing.T, hub *Hub, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for hub.GetClientCount() < n {
		if time.Now().After(deadline) {
			t.Fatal("clients did not register")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// An event raised on one replica reaches the tenant's clients connected to
// another replica, exactly once, and never another tenant's clients.
func TestWebSocketEventsFanOutAcrossReplicas(t *testing.T) {
	mr := miniredis.RunT(t)
	newBus := func() *redis.Client {
		c := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { c.Close() })
		return c
	}
	auth := middleware.NewJWTAuth()
	one := newWSReplica(t, auth, newBus())
	two := newWSReplica(t, auth, newBus())
	tenantA, tenantB := uuid.New(), uuid.New()

	onOne, _, err := one.dial(one.token(t, tenantA), "")
	if err != nil {
		t.Fatal(err)
	}
	defer onOne.Close()
	onTwo, _, err := two.dial(two.token(t, tenantA), "")
	if err != nil {
		t.Fatal(err)
	}
	defer onTwo.Close()
	otherTenant, _, err := two.dial(two.token(t, tenantB), "")
	if err != nil {
		t.Fatal(err)
	}
	defer otherTenant.Close()
	waitClients(t, one.hub, 1)
	waitClients(t, two.hub, 2)

	// Both hubs must be subscribed before the event is published.
	deadline := time.Now().Add(2 * time.Second)
	for len(mr.PubSubNumSub(realtimeChannel)) == 0 || mr.PubSubNumSub(realtimeChannel)[realtimeChannel] < 2 {
		if time.Now().After(deadline) {
			t.Fatal("hubs did not subscribe")
		}
		time.Sleep(10 * time.Millisecond)
	}

	one.hub.Broadcast(tenantA, "scan", "completed", map[string]string{"name": "event-1"})

	for name, c := range map[string]*websocket.Conn{"same replica": onOne, "other replica": onTwo} {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, msg, err := c.ReadMessage()
		if err != nil || !strings.Contains(string(msg), "event-1") {
			t.Fatalf("%s: tenant client did not receive the event: %v %q", name, err, msg)
		}
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if _, msg, err := c.ReadMessage(); err == nil {
			t.Fatalf("%s: event delivered twice: %q", name, msg)
		}
	}
	otherTenant.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, msg, err := otherTenant.ReadMessage(); err == nil {
		t.Fatalf("another tenant received the event: %q", msg)
	}
}

// Without Redis (or while it is down) local clients still get events.
func TestWebSocketDeliversLocallyWhenRedisIsDown(t *testing.T) {
	mr := miniredis.RunT(t)
	bus := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1, DialTimeout: 100 * time.Millisecond})
	t.Cleanup(func() { bus.Close() })
	e := newWSReplica(t, middleware.NewJWTAuth(), bus)
	tenant := uuid.New()
	c, _, err := e.dial(e.token(t, tenant), "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitClients(t, e.hub, 1)
	mr.Close()

	e.hub.Broadcast(tenant, "artifact", "created", map[string]string{"name": "local-only"})
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, msg, err := c.ReadMessage(); err != nil || !strings.Contains(string(msg), "local-only") {
		t.Fatalf("local client missed the event with Redis down: %v %q", err, msg)
	}
}

// A client that floods pings without reading is dropped while its reader is
// still answering it: that must not bring the server down.
func TestWebSocketSlowClientIsDropped(t *testing.T) {
	hub := NewHub(nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go hub.Run(ctx)
	tenant := uuid.New()
	connected := make(chan *Client, 1)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		c := &Client{hub: hub, conn: conn, send: make(chan []byte, 1), done: make(chan struct{}), tenantID: tenant}
		hub.register <- c
		go c.readPump() // no writePump: the client reads nothing
		connected <- c
	}))
	defer srv.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := <-connected
	ping := []byte(`{"type":"ping"}`)
	for i := 0; i < 50; i++ {
		_ = conn.WriteMessage(websocket.TextMessage, ping)
	}
	hub.Broadcast(tenant, "x", "y", nil)
	hub.Broadcast(tenant, "x", "y", nil)
	select {
	case <-client.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the client was not dropped")
	}
	for i := 0; i < 50; i++ {
		_ = conn.WriteMessage(websocket.TextMessage, ping)
	}
	conn.Close()
	time.Sleep(100 * time.Millisecond) // a panic would end the test binary
	if hub.GetClientCount() != 0 {
		t.Error("still connected")
	}
}
