// src/components/Debug/NotificationTest.js - Test component for notifications
import React from 'react';
import { useNotifications } from '../../context/NotificationsContext';
import Button from '../UI/Button';

const NotificationTest = () => {
  const { 
    addManualNotification, 
    isConnected, 
    isConnecting, 
    connectionId,
    unreadCount,
    notifications 
  } = useNotifications();

  const testNotifications = [
    {
      type: 'new_reply',
      title: 'New Reply',
      message: 'Someone replied to your post in "React Best Practices"',
      data: { topic_id: 1, post_id: 5, author_email: 'john@example.com' }
    },
    {
      type: 'new_comment',
      title: 'New Comment',
      message: 'Your post received a new comment',
      data: { post_id: 3, author_email: 'jane@example.com' }
    },
    {
      type: 'post_liked',
      title: 'Post Liked',
      message: 'Someone liked your post about JavaScript closures',
      data: { post_id: 7, author_email: 'mike@example.com' }
    },
    {
      type: 'success',
      title: 'Success',
      message: 'Your profile has been updated successfully'
    },
    {
      type: 'error',
      title: 'Error',
      message: 'Failed to upload image. Please try again.'
    },
    {
      type: 'warning',
      title: 'Warning',
      message: 'Your session will expire in 5 minutes'
    },
    {
      type: 'info',
      title: 'Info',
      message: 'New forum guidelines have been published'
    }
  ];

  const handleTestNotification = (notification) => {
    addManualNotification(
      notification.type,
      notification.title,
      notification.message,
      notification.data
    );
  };

  return (
    <div className="bg-white rounded-lg shadow p-6 mb-6">
      <h3 className="text-lg font-semibold text-gray-900 mb-4">
        🧪 Notification Testing Panel
      </h3>
      
      {/* Connection Status */}
      <div className="mb-6 p-4 bg-gray-50 rounded-lg">
        <h4 className="font-medium text-gray-900 mb-2">WebSocket Status</h4>
        <div className="space-y-2 text-sm">
          <div className="flex items-center space-x-2">
            <span className={`w-3 h-3 rounded-full ${
              isConnected ? 'bg-green-500' : 
              isConnecting ? 'bg-yellow-500' : 'bg-red-500'
            }`} />
            <span>
              {isConnected ? 'Connected' : 
               isConnecting ? 'Connecting...' : 'Disconnected'}
            </span>
          </div>
          {connectionId && (
            <div>Connection ID: <code className="text-xs bg-gray-200 px-1 rounded">{connectionId}</code></div>
          )}
          <div>Unread Notifications: <strong>{unreadCount}</strong></div>
          <div>Total Notifications: <strong>{notifications.length}</strong></div>
        </div>
      </div>

      {/* Test Buttons */}
      <div className="space-y-4">
        <h4 className="font-medium text-gray-900">Test Notifications</h4>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {testNotifications.map((notification, index) => (
            <Button
              key={index}
              variant="outline"
              size="sm"
              onClick={() => handleTestNotification(notification)}
              className="justify-start text-left"
            >
              <span className="mr-2">
                {notification.type === 'new_reply' && '💬'}
                {notification.type === 'new_comment' && '💭'}
                {notification.type === 'post_liked' && '❤️'}
                {notification.type === 'success' && '✅'}
                {notification.type === 'error' && '❌'}
                {notification.type === 'warning' && '⚠️'}
                {notification.type === 'info' && 'ℹ️'}
              </span>
              {notification.title}
            </Button>
          ))}
        </div>
        
        {/* Bulk Test */}
        <div className="pt-4 border-t border-gray-200">
          <Button
            onClick={() => {
              testNotifications.forEach((notification, index) => {
                setTimeout(() => {
                  handleTestNotification(notification);
                }, index * 1000);
              });
            }}
            className="w-full"
          >
            🚀 Test All Notifications (1s intervals)
          </Button>
        </div>
      </div>

      {/* Instructions */}
      <div className="mt-6 p-4 bg-blue-50 rounded-lg">
        <h4 className="font-medium text-blue-900 mb-2">How to Test</h4>
        <ul className="text-sm text-blue-800 space-y-1">
          <li>• Click any notification button above to trigger a test notification</li>
          <li>• Watch for toast notifications in the top-right corner</li>
          <li>• Check the notification bell in the header for the badge count</li>
          <li>• Click the bell to see the notification dropdown</li>
          <li>• Test WebSocket by opening multiple tabs (notifications sync across tabs)</li>
        </ul>
      </div>

      {/* Environment Variables Note */}
      <div className="mt-4 p-4 bg-yellow-50 rounded-lg">
        <h4 className="font-medium text-yellow-900 mb-2">⚙️ Configuration</h4>
        <p className="text-sm text-yellow-800">
          Make sure to set <code className="bg-yellow-200 px-1 rounded">VITE_WS_URL</code> in your .env file:
        </p>
        <code className="block mt-2 text-xs bg-yellow-200 p-2 rounded">
          VITE_WS_URL=ws://localhost:8000
        </code>
      </div>
    </div>
  );
};

export default NotificationTest;