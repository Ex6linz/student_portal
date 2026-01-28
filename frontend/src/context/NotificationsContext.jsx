// src/context/NotificationsContext.js
import React, { createContext, useContext, useState, useEffect } from 'react';
import { useAuth } from './AuthContext';
import wsClient from '../api/websocket';

const NotificationsContext = createContext(null);

export const useNotifications = () => {
  const context = useContext(NotificationsContext);
  if (!context) {
    throw new Error('useNotifications must be used within a NotificationsProvider');
  }
  return context;
};

export const NotificationsProvider = ({ children }) => {
  const { isAuthenticated, user } = useAuth();
  const [notifications, setNotifications] = useState([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [isConnected, setIsConnected] = useState(false);
  const [isConnecting, setIsConnecting] = useState(false);
  const [toasts, setToasts] = useState([]);

  // WebSocket connection management
  useEffect(() => {
    if (isAuthenticated && user) {
      // Connect to WebSocket
      setIsConnecting(true);
      wsClient.connect();

      // Set up event listeners
      const handleConnected = () => {
        setIsConnected(true);
        setIsConnecting(false);
        console.log('Notifications WebSocket connected');
      };

      const handleDisconnected = () => {
        setIsConnected(false);
        setIsConnecting(false);
        console.log('Notifications WebSocket disconnected');
      };

      const handleError = (error) => {
        setIsConnecting(false);
        console.error('Notifications WebSocket error:', error);
      };

      const handleNotification = (notification) => {
        addNotification(notification);
        showToast(notification);
      };

      // Register event listeners
      wsClient.on('connected', handleConnected);
      wsClient.on('disconnected', handleDisconnected);
      wsClient.on('error', handleError);
      wsClient.on('notification', handleNotification);

      // Cleanup
      return () => {
        wsClient.off('connected', handleConnected);
        wsClient.off('disconnected', handleDisconnected);
        wsClient.off('error', handleError);
        wsClient.off('notification', handleNotification);
        wsClient.disconnect();
        setIsConnected(false);
        setIsConnecting(false);
      };
    } else {
      // Disconnect if not authenticated
      wsClient.disconnect();
      setIsConnected(false);
      setIsConnecting(false);
      setNotifications([]);
      setUnreadCount(0);
    }
  }, [isAuthenticated, user]);

  // Add notification to list
  const addNotification = (notification) => {
    const newNotification = {
      id: Math.random().toString(36).substr(2, 9),
      ...notification,
      timestamp: new Date().toISOString(),
      read: false,
    };

    setNotifications(prev => [newNotification, ...prev.slice(0, 49)]); // Keep last 50
    setUnreadCount(prev => prev + 1);
  };

  // Show toast notification
  const showToast = (notification) => {
    const toast = {
      id: Math.random().toString(36).substr(2, 9),
      ...notification,
      timestamp: new Date().toISOString(),
    };

    setToasts(prev => [...prev, toast]);

    // Auto-remove toast after 5 seconds
    setTimeout(() => {
      removeToast(toast.id);
    }, 5000);
  };

  // Remove toast
  const removeToast = (toastId) => {
    setToasts(prev => prev.filter(toast => toast.id !== toastId));
  };

  // Mark notification as read
  const markAsRead = (notificationId) => {
    setNotifications(prev =>
      prev.map(notification =>
        notification.id === notificationId
          ? { ...notification, read: true }
          : notification
      )
    );

    setUnreadCount(prev => Math.max(0, prev - 1));
  };

  // Mark all notifications as read
  const markAllAsRead = () => {
    setNotifications(prev =>
      prev.map(notification => ({ ...notification, read: true }))
    );
    setUnreadCount(0);
  };

  // Clear all notifications
  const clearAllNotifications = () => {
    setNotifications([]);
    setUnreadCount(0);
  };

  // Clear notification
  const clearNotification = (notificationId) => {
    const notification = notifications.find(n => n.id === notificationId);
    if (notification && !notification.read) {
      setUnreadCount(prev => Math.max(0, prev - 1));
    }
    setNotifications(prev => prev.filter(n => n.id !== notificationId));
  };

  // Manually add notification (for testing or other purposes)
  const addManualNotification = (type, title, message, data = {}) => {
    addNotification({
      type,
      title,
      message,
      data
    });
  };

  // Get notifications by type
  const getNotificationsByType = (type) => {
    return notifications.filter(n => n.type === type);
  };

  const value = {
    // Connection status
    isConnected,
    isConnecting,
    
    // Notifications
    notifications,
    unreadCount,
    
    // Toasts
    toasts,
    
    // Actions
    markAsRead,
    markAllAsRead,
    clearAllNotifications,
    clearNotification,
    removeToast,
    addManualNotification,
    getNotificationsByType,
    
    // Connection info
    connectionId: wsClient.getConnectionId(),
  };

  return (
    <NotificationsContext.Provider value={value}>
      {children}
    </NotificationsContext.Provider>
  );
};