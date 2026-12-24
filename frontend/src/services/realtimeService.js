/**
 * Real-time updates over one shared WebSocket (/ws/updates).
 *
 * There is at most one socket, or one pending reconnect, at any time:
 * subscribing while a connection is being made does not open another one.
 * (Opening a socket per subscription used to exhaust the browser's
 * connections to the API host, which made ordinary requests wait.)
 * When the server cannot be reached the service retries with exponential
 * backoff, gives up after a few attempts, and tries again later only when
 * someone subscribes or the browser comes back online.
 */
import { getAPIBaseURL } from '../constants/apiConfig';
import { csrfToken } from '../utils/httpSession';
import logger from '../utils/logger';

const MAX_RECONNECT_ATTEMPTS = 5;
const BASE_RECONNECT_DELAY = 1000;
const RETRY_AFTER_GIVING_UP = 60000;
const HEARTBEAT_INTERVAL = 30000;

const OPEN = 1;
const CONNECTING = 0;

export class RealtimeService {
  constructor({ baseURL, WebSocketImpl } = {}) {
    this.baseURLOverride = baseURL;
    this.WebSocketImpl = WebSocketImpl;
    this.subscribers = new Map();
    this.ws = null;
    this.reconnectAttempts = 0;
    this.reconnectTimer = null;
    this.gaveUpAt = 0;
    this.heartbeatInterval = null;
    this.isConnected = false;

    if (typeof window !== 'undefined' && window.addEventListener) {
      window.addEventListener('online', () => {
        this.gaveUpAt = 0;
        this.reconnectAttempts = 0;
        if (this.hasSubscribers()) this.connect();
      });
    }
  }

  // The socket goes to the same origin as API requests, read at connect time
  // so the tenant-aware address is used.
  get wsURL() {
    const origin = (this.baseURLOverride || process.env.REACT_APP_API_URL || getAPIBaseURL()).replace(/\/api\/v1\/?$/, '');
    return origin.replace(/^http/, 'ws');
  }

  hasSubscribers() {
    for (const list of this.subscribers.values()) {
      if (list.length > 0) return true;
    }
    return false;
  }

  /**
   * Open the connection unless one is open, being opened or scheduled.
   */
  connect() {
    if (this.isConnected || this.reconnectTimer) return;
    if (this.ws && (this.ws.readyState === CONNECTING || this.ws.readyState === OPEN)) return;
    if (this.gaveUpAt && Date.now() - this.gaveUpAt < RETRY_AFTER_GIVING_UP) return;
    if (this.gaveUpAt) {
      this.gaveUpAt = 0;
      this.reconnectAttempts = 0;
    }
    this.openSocket();
  }

  openSocket() {
    // The server only accepts authenticated connections. The session cookie is
    // HttpOnly; its readable CSRF companion shows whether there is one.
    if (!csrfToken()) return;
    const WS = this.WebSocketImpl || (typeof WebSocket !== 'undefined' ? WebSocket : null);
    if (!WS) return;

    let ws;
    try {
      // The browser sends the session cookie with the upgrade (same origin only).
      ws = new WS(`${this.wsURL}/ws/updates`, ['securestor.v1']);
    } catch (error) {
      logger.error('[RealtimeService] Error creating WebSocket:', error);
      this.scheduleReconnect();
      return;
    }
    this.ws = ws;

    ws.onopen = () => {
      if (this.ws !== ws) return;
      this.isConnected = true;
      this.reconnectAttempts = 0;
      this.startHeartbeat();
      this.notifySubscribers('connection', { status: 'connected', type: 'websocket' });
    };

    ws.onmessage = (event) => {
      try {
        this.handleMessage(JSON.parse(event.data));
      } catch (error) {
        logger.error('[RealtimeService] Error parsing WebSocket message:', error);
      }
    };

    ws.onerror = () => {
      // onclose follows and handles the reconnect
      if (this.ws === ws) this.notifySubscribers('error', { error: 'WebSocket connection error' });
    };

    ws.onclose = () => {
      if (this.ws !== ws) return; // replaced or disconnected on purpose
      this.ws = null;
      const wasConnected = this.isConnected;
      this.isConnected = false;
      this.stopHeartbeat();
      if (wasConnected) this.notifySubscribers('connection', { status: 'disconnected' });
      if (this.hasSubscribers()) this.scheduleReconnect();
    };
  }

  scheduleReconnect() {
    if (this.reconnectTimer) return;
    if (this.reconnectAttempts >= MAX_RECONNECT_ATTEMPTS) {
      this.gaveUpAt = Date.now();
      this.notifySubscribers('connection', {
        status: 'failed',
        message: 'Failed to establish real-time connection',
      });
      return;
    }
    this.reconnectAttempts += 1;
    const delay = BASE_RECONNECT_DELAY * 2 ** (this.reconnectAttempts - 1);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (!this.isConnected && !this.ws) this.openSocket();
    }, delay);
  }

  /**
   * Handle incoming messages
   */
  handleMessage(message) {
    const { type, event, data } = message;
    if (event) {
      this.notifySubscribers(event, data);
    }
    // Type subscribers (e.g., 'artifact', 'repository', 'scan')
    if (type) {
      this.notifySubscribers(type, { event, data });
    }
    this.notifySubscribers('*', message);
  }

  notifySubscribers(event, data) {
    const eventSubscribers = [...(this.subscribers.get(event) || [])];
    eventSubscribers.forEach(callback => {
      try {
        callback(data);
      } catch (error) {
        logger.error(`[RealtimeService] Error in subscriber callback for ${event}:`, error);
      }
    });
  }

  /**
   * Subscribe to an event; returns the unsubscribe function.
   */
  subscribe(event, callback) {
    if (!this.subscribers.has(event)) {
      this.subscribers.set(event, []);
    }
    this.subscribers.get(event).push(callback);
    this.connect();
    return () => this.unsubscribe(event, callback);
  }

  unsubscribe(event, callback) {
    const callbacks = this.subscribers.get(event);
    if (callbacks) {
      const index = callbacks.indexOf(callback);
      if (index > -1) {
        callbacks.splice(index, 1);
      }
    }
  }

  send(message) {
    if (this.ws && this.ws.readyState === OPEN) {
      this.ws.send(JSON.stringify(message));
      return true;
    }
    return false;
  }

  startHeartbeat() {
    this.stopHeartbeat();
    this.heartbeatInterval = setInterval(() => {
      if (this.ws && this.ws.readyState === OPEN) {
        this.ws.send(JSON.stringify({ type: 'ping' }));
      }
    }, HEARTBEAT_INTERVAL);
  }

  stopHeartbeat() {
    if (this.heartbeatInterval) {
      clearInterval(this.heartbeatInterval);
      this.heartbeatInterval = null;
    }
  }

  /**
   * Disconnect and clean up
   */
  disconnect() {
    this.stopHeartbeat();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    const ws = this.ws;
    this.ws = null;
    if (ws) ws.close();
    this.isConnected = false;
    this.reconnectAttempts = 0;
    this.gaveUpAt = 0;
    this.subscribers.clear();
  }

  getStatus() {
    return {
      isConnected: this.isConnected,
      type: this.ws ? 'websocket' : 'none',
      subscribers: this.subscribers.size,
    };
  }
}

// Export singleton instance
const realtimeService = new RealtimeService();
export default realtimeService;
