// src/utils/websocket.js
import { getAccessToken } from '../api/client';

class WebSocketClient {
  constructor() {
    this.ws = null;
    this.reconnectAttempts = 0;
    this.maxReconnectAttempts = 5;
    this.reconnectInterval = 1000; // Start with 1 second
    this.listeners = new Map();
    this.isConnecting = false;
    this.shouldReconnect = true;
    this.connectionId = null;
  }

  connect() {
    if (this.ws && (this.ws.readyState === WebSocket.CONNECTING || this.ws.readyState === WebSocket.OPEN)) {
      return;
    }

    const token = getAccessToken();
    if (!token) {
      console.warn('No access token available for WebSocket connection');
      return;
    }

    const wsUrl = `${import.meta.env.VITE_WS_URL || 'ws://localhost:8000'}/api/v1/ws/notifications?token=${token}`;
    
    this.isConnecting = true;
    this.ws = new WebSocket(wsUrl);

    this.ws.onopen = (event) => {
      console.log('WebSocket connected');
      this.isConnecting = false;
      this.reconnectAttempts = 0;
      this.reconnectInterval = 1000;
      this.emit('connected', event);
    };

    this.ws.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        this.handleMessage(data);
      } catch (error) {
        console.error('Failed to parse WebSocket message:', error);
      }
    };

    this.ws.onclose = (event) => {
      console.log('WebSocket disconnected:', event.code, event.reason);
      this.isConnecting = false;
      this.connectionId = null;
      this.emit('disconnected', event);

      if (this.shouldReconnect && this.reconnectAttempts < this.maxReconnectAttempts) {
        this.scheduleReconnect();
      }
    };

    this.ws.onerror = (error) => {
      console.error('WebSocket error:', error);
      this.isConnecting = false;
      this.emit('error', error);
    };
  }

  handleMessage(data) {
    // Handle different message types
    switch (data.type) {
      case 'connection_established':
        this.connectionId = data.connection_id;
        console.log('WebSocket connection established:', data.message);
        this.emit('connection_established', data);
        break;
      
      case 'new_reply':
        this.emit('notification', {
          type: 'new_reply',
          title: 'New Reply',
          message: data.message,
          data: data
        });
        break;
      
      case 'new_comment':
        this.emit('notification', {
          type: 'new_comment',
          title: 'New Comment',
          message: data.message,
          data: data
        });
        break;
      
      case 'post_liked':
        this.emit('notification', {
          type: 'post_liked',
          title: 'Post Liked',
          message: data.message,
          data: data
        });
        break;
      
      case 'post_unliked':
        this.emit('notification', {
          type: 'post_unliked',
          title: 'Post Unliked',
          message: data.message,
          data: data
        });
        break;
      
      default:
        // Generic notification
        this.emit('notification', {
          type: data.type || 'notification',
          title: data.title || 'Notification',
          message: data.message || 'You have a new notification',
          data: data
        });
        break;
    }
  }

  scheduleReconnect() {
    if (!this.shouldReconnect) return;

    this.reconnectAttempts++;
    const delay = Math.min(this.reconnectInterval * Math.pow(2, this.reconnectAttempts - 1), 30000);
    
    console.log(`Scheduling WebSocket reconnection attempt ${this.reconnectAttempts} in ${delay}ms`);
    
    setTimeout(() => {
      if (this.shouldReconnect) {
        this.connect();
      }
    }, delay);
  }

  disconnect() {
    this.shouldReconnect = false;
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
    this.connectionId = null;
  }

  // Event listener management
  on(event, callback) {
    if (!this.listeners.has(event)) {
      this.listeners.set(event, new Set());
    }
    this.listeners.get(event).add(callback);
  }

  off(event, callback) {
    if (this.listeners.has(event)) {
      this.listeners.get(event).delete(callback);
    }
  }

  emit(event, data) {
    if (this.listeners.has(event)) {
      this.listeners.get(event).forEach(callback => {
        try {
          callback(data);
        } catch (error) {
          console.error('Error in WebSocket event callback:', error);
        }
      });
    }
  }

  // Connection status
  isConnected() {
    return this.ws && this.ws.readyState === WebSocket.OPEN;
  }

  isConnecting() {
    return this.isConnecting;
  }

  getConnectionId() {
    return this.connectionId;
  }

  // Send message (if needed for future features)
  send(message) {
    if (this.isConnected()) {
      this.ws.send(JSON.stringify(message));
    } else {
      console.warn('WebSocket not connected, cannot send message');
    }
  }
}

// Create singleton instance
const wsClient = new WebSocketClient();

export default wsClient;