package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"
	"github.com/securestor/securestor/internal/metrics"
	"github.com/securestor/securestor/internal/middleware"
)

// wsSubprotocol is selected by the server. Browsers cannot set an Authorization header on a WebSocket,
// so they offer the JWT as a second subprotocol, "bearer.<jwt>", which keeps it out of URLs and access logs.
const (
	wsSubprotocol   = "securestor.v1"
	wsBearerPrefix  = "bearer."
	wsMaxMessageLen = 4096
)

// Client represents a WebSocket client
type Client struct {
	hub      *Hub
	conn     *websocket.Conn
	send     chan []byte
	done     chan struct{} // closed by the hub when it drops the client; send never is
	id       string
	tenantID uuid.UUID
}

// tenantMessage is delivered only to clients of the same tenant.
type tenantMessage struct {
	tenantID uuid.UUID
	payload  []byte
}

// realtimeChannel is the Redis pub/sub channel the replicas share.
const realtimeChannel = "securestor:realtime:v1"

// busEnvelope is one event on realtimeChannel.
type busEnvelope struct {
	Node    string          `json:"n"`
	Tenant  uuid.UUID       `json:"t"`
	Payload json.RawMessage `json:"p"`
}

// Hub keeps this replica's WebSocket clients and delivers events to them.
//
// Each client is connected to one replica, but events happen on any replica.
// With Redis, Broadcast delivers to local clients at once and publishes the
// event; every other replica receives it and delivers it to its own clients
// of that tenant. Delivery is at most once (Redis pub/sub keeps nothing for a
// replica that is disconnected), which suits notifications: the UI reloads
// its data when it reconnects. Without Redis, events reach only the clients
// of the replica where they happened.
type Hub struct {
	clients    map[*Client]bool
	broadcast  chan tenantMessage
	register   chan *Client
	unregister chan *Client
	mu         sync.RWMutex

	bus     *redis.Client
	node    string
	publish chan busEnvelope
}

// NewHub creates a hub. bus may be nil (single replica).
func NewHub(bus *redis.Client) *Hub {
	return &Hub{
		clients:    make(map[*Client]bool),
		broadcast:  make(chan tenantMessage, 256),
		register:   make(chan *Client),
		unregister: make(chan *Client),
		bus:        bus,
		node:       uuid.NewString(),
		publish:    make(chan busEnvelope, 1024),
	}
}

// Run delivers events until ctx ends.
func (h *Hub) Run(ctx context.Context) {
	if h.bus != nil {
		go h.publishLoop(ctx)
		go h.subscribeLoop(ctx)
	}
	for {
		select {
		case <-ctx.Done():
			return

		case client := <-h.register:
			h.mu.Lock()
			h.clients[client] = true
			h.mu.Unlock()
			slog.InfoContext(ctx, "websocket client connected", "user_id", client.id, "tenant_id", client.tenantID, "clients", len(h.clients))

		case client := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				close(client.done)
				slog.InfoContext(ctx, "websocket client disconnected", "user_id", client.id, "tenant_id", client.tenantID, "clients", len(h.clients))
			}
			h.mu.Unlock()

		case message := <-h.broadcast:
			h.mu.Lock()
			for client := range h.clients {
				if client.tenantID != message.tenantID {
					continue
				}
				select {
				case client.send <- message.payload:
				default:
					// A client that cannot keep up is dropped; it reconnects and reloads.
					metrics.RealtimeEvents.WithLabelValues("dropped").Inc()
					close(client.done)
					delete(h.clients, client)
				}
			}
			h.mu.Unlock()
		}
	}
}

// deliverLocal queues a message for this replica's clients of one tenant.
func (h *Hub) deliverLocal(tenantID uuid.UUID, payload []byte) {
	select {
	case h.broadcast <- tenantMessage{tenantID: tenantID, payload: payload}:
	default:
		metrics.RealtimeEvents.WithLabelValues("dropped").Inc()
		slog.Warn("websocket broadcast queue full, dropping an event", "tenant_id", tenantID)
	}
}

// publishLoop sends events to the other replicas. Publishing happens here,
// not in Broadcast, so a slow or unavailable Redis never delays a request.
func (h *Hub) publishLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case env := <-h.publish:
			data, err := json.Marshal(env)
			if err != nil {
				continue
			}
			pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			err = h.bus.Publish(pctx, realtimeChannel, data).Err()
			cancel()
			if err != nil {
				metrics.RealtimeEvents.WithLabelValues("publish_failed").Inc()
				continue
			}
			metrics.RealtimeEvents.WithLabelValues("published").Inc()
		}
	}
}

// subscribeLoop delivers other replicas' events to this replica's clients.
// The client library resubscribes by itself after a lost connection.
func (h *Hub) subscribeLoop(ctx context.Context) {
	sub := h.bus.Subscribe(ctx, realtimeChannel)
	defer sub.Close()
	ch := sub.Channel()
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-ch:
			if !ok {
				return
			}
			var env busEnvelope
			if err := json.Unmarshal([]byte(msg.Payload), &env); err != nil || env.Node == h.node || env.Tenant == uuid.Nil {
				continue
			}
			metrics.RealtimeEvents.WithLabelValues("received").Inc()
			h.deliverLocal(env.Tenant, env.Payload)
		}
	}
}

// Broadcast sends a message to the connected clients of one tenant only, on
// every replica.
func (h *Hub) Broadcast(tenantID uuid.UUID, messageType string, event string, data interface{}) {
	message := map[string]interface{}{
		"type":      messageType,
		"event":     event,
		"data":      data,
		"timestamp": time.Now().Unix(),
	}

	jsonMessage, err := json.Marshal(message)
	if err != nil {
		slog.Error("failed to marshal websocket message", "tenant_id", tenantID, "event", event, "error", err)
		return
	}

	h.deliverLocal(tenantID, jsonMessage)
	if h.bus != nil {
		select {
		case h.publish <- busEnvelope{Node: h.node, Tenant: tenantID, Payload: jsonMessage}:
		default:
			metrics.RealtimeEvents.WithLabelValues("publish_failed").Inc()
		}
	}
}

// GetClientCount returns the number of connected clients
func (h *Hub) GetClientCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

// readPump reads messages from the WebSocket connection
func (c *Client) readPump() {
	defer func() {
		c.hub.unregister <- c
		c.conn.Close()
	}()

	c.conn.SetReadLimit(wsMaxMessageLen)
	c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	c.conn.SetPongHandler(func(string) error {
		c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		return nil
	})

	for {
		_, message, err := c.conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				slog.Warn("websocket closed unexpectedly", "user_id", c.id, "tenant_id", c.tenantID, "error", err)
			}
			break
		}

		// Handle incoming messages (e.g., ping)
		var msg map[string]interface{}
		if err := json.Unmarshal(message, &msg); err == nil {
			if msgType, ok := msg["type"].(string); ok && msgType == "ping" {
				// Respond with pong
				pong := map[string]string{"type": "pong"}
				if pongJSON, err := json.Marshal(pong); err == nil {
					select {
					case c.send <- pongJSON:
					default: // it sends faster than it reads
					}
				}
			}
		}
	}
}

// writePump writes messages to the WebSocket connection
func (c *Client) writePump() {
	ticker := time.NewTicker(54 * time.Second)
	defer func() {
		ticker.Stop()
		c.conn.Close()
	}()

	for {
		select {
		case <-c.done:
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			c.conn.WriteMessage(websocket.CloseMessage, []byte{})
			return

		case message := <-c.send:
			// One event per message: the browser parses each as one JSON value
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.TextMessage, message); err != nil {
				return
			}

		case <-ticker.C:
			c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// websocketToken returns the JWT offered as "Authorization: Bearer" (non-browser clients), as a
// "bearer.<jwt>" subprotocol, or in the HttpOnly session cookie (browsers). fromCookie means the
// browser attached it on its own, so the caller must insist on a same-origin page (no CSRF token
// can ride on an upgrade).
func websocketToken(r *http.Request) (token string, fromCookie bool) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(h[len("Bearer "):]), false
	}
	for _, header := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(header, ",") {
			if p = strings.TrimSpace(p); strings.HasPrefix(p, wsBearerPrefix) {
				return p[len(wsBearerPrefix):], false
			}
		}
	}
	if ck, err := r.Cookie(middleware.SessionCookie); err == nil && ck.Value != "" {
		return ck.Value, true
	}
	return "", false
}

// sameOrigin accepts a browser page served from the host that received the upgrade.
func sameOrigin(r *http.Request) bool {
	u, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
}

// handleWebSocket upgrades authenticated, allowed-origin requests and binds the client to its tenant.
func (s *Server) handleWebSocket(c *gin.Context) {
	token, fromCookie := websocketToken(c.Request)
	if token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
		return
	}
	if fromCookie && !sameOrigin(c.Request) {
		c.JSON(http.StatusForbidden, gin.H{"error": "Cross-origin session"})
		return
	}
	auth, err := s.ginJWTAuth.AuthenticateToken(token)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid token"})
		return
	}

	upgrader := websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
		Subprotocols:    []string{wsSubprotocol},
		CheckOrigin:     func(r *http.Request) bool { return s.originPolicy.Allowed(r.Header.Get("Origin")) || sameOrigin(r) },
	}
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		slog.WarnContext(c.Request.Context(), "websocket upgrade failed", "error", err)
		return
	}

	client := &Client{
		hub:      s.wsHub,
		conn:     conn,
		send:     make(chan []byte, 256),
		done:     make(chan struct{}),
		id:       auth.UserID.String(),
		tenantID: auth.TenantID,
	}

	client.hub.register <- client

	// Start goroutines for reading and writing
	go client.writePump()
	go client.readPump()
}

// BroadcastArtifactUpdate broadcasts artifact updates to one tenant's connected clients
func (s *Server) BroadcastArtifactUpdate(tenantID uuid.UUID, event string, data interface{}) {
	if s.wsHub != nil {
		s.wsHub.Broadcast(tenantID, "artifact", event, data)
	}
}

// BroadcastRepositoryUpdate broadcasts repository updates to one tenant's connected clients
func (s *Server) BroadcastRepositoryUpdate(tenantID uuid.UUID, event string, data interface{}) {
	if s.wsHub != nil {
		s.wsHub.Broadcast(tenantID, "repository", event, data)
	}
}

// BroadcastScanUpdate broadcasts scan updates to one tenant's connected clients
func (s *Server) BroadcastScanUpdate(tenantID uuid.UUID, event string, data interface{}) {
	if s.wsHub != nil {
		s.wsHub.Broadcast(tenantID, "scan", event, data)
	}
}

// BroadcastComplianceUpdate broadcasts compliance updates to one tenant's connected clients
func (s *Server) BroadcastComplianceUpdate(tenantID uuid.UUID, event string, data interface{}) {
	if s.wsHub != nil {
		s.wsHub.Broadcast(tenantID, "compliance", event, data)
	}
}

// BroadcastUserUpdate broadcasts user updates to one tenant's connected clients
func (s *Server) BroadcastUserUpdate(tenantID uuid.UUID, event string, data interface{}) {
	if s.wsHub != nil {
		s.wsHub.Broadcast(tenantID, "user", event, data)
	}
}
