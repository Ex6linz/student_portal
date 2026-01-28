// src/pages/Dashboard.js - Updated with notification test panel
import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useNotifications } from '../context/NotificationsContext';
import Button from '../components/UI/Button';
import NotificationTest from '../components/Debug/NotificationTest';

const Dashboard = () => {
  const { user } = useAuth();
  const { unreadCount, isConnected, isConnecting } = useNotifications();
  const [showNotificationTest, setShowNotificationTest] = useState(false);

  const quickActions = [
    {
      title: 'Browse Forum',
      description: 'Explore topics and join discussions',
      icon: '💬',
      link: '/forum',
      color: 'bg-blue-500'
    },
    {
      title: 'Upload Media',
      description: 'Share images and files',
      icon: '📁',
      link: '/media',
      color: 'bg-green-500'
    },
    {
      title: 'View Profile',
      description: 'Manage your account settings',
      icon: '👤',
      link: '/profile',
      color: 'bg-purple-500'
    }
  ];

  const stats = [
    { label: 'My Posts', value: '0', icon: '📝' },
    { label: 'Comments', value: '0', icon: '💭' },
    { label: 'Likes Received', value: '0', icon: '❤️' },
    { label: 'Media Files', value: '0', icon: '📸' }
  ];

  const connectionStatus = isConnecting ? 'connecting' : isConnected ? 'connected' : 'disconnected';

  return (
    <div className="max-w-7xl mx-auto py-6 sm:px-6 lg:px-8">
      {/* Welcome Section */}
      <div className="px-4 py-6 sm:px-0">
        <div className="bg-white overflow-hidden shadow rounded-lg">
          <div className="px-4 py-5 sm:p-6">
            <div className="flex items-center">
              <div className="flex-shrink-0">
                <div className="h-20 w-20 rounded-full bg-blue-600 flex items-center justify-center text-white text-2xl font-bold">
                  {user?.email?.[0]?.toUpperCase() || '?'}
                </div>
              </div>
              <div className="ml-5 w-0 flex-1">
                <dl>
                  <dt className="text-sm font-medium text-gray-500 truncate">
                    Welcome back
                  </dt>
                  <dd className="text-lg font-medium text-gray-900">
                    {user?.display_name || user?.email || 'Student'}
                  </dd>
                  <dd className="text-sm text-gray-500">
                    {user?.email}
                  </dd>
                </dl>
              </div>
              <div className="ml-5 flex-shrink-0">
                <span className="inline-flex items-center px-3 py-0.5 rounded-full text-sm font-medium bg-green-100 text-green-800">
                  ✅ Active
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* System Status Section - NEW */}
      <div className="px-4 sm:px-0 mb-6">
        <div className="bg-white overflow-hidden shadow rounded-lg">
          <div className="px-4 py-5 sm:p-6">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-lg font-medium text-gray-900 mb-3">
                  🔔 Real-time Notifications
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                  {/* Connection Status */}
                  <div className="flex items-center space-x-3">
                    <span className={`w-3 h-3 rounded-full ${
                      connectionStatus === 'connected' ? 'bg-green-500' :
                      connectionStatus === 'connecting' ? 'bg-yellow-500 animate-pulse' :
                      'bg-red-500'
                    }`}></span>
                    <div>
                      <p className="text-sm font-medium text-gray-900">WebSocket</p>
                      <p className="text-xs text-gray-500 capitalize">
                        {connectionStatus === 'connected' && '✅ Connected'}
                        {connectionStatus === 'connecting' && '⏳ Connecting...'}
                        {connectionStatus === 'disconnected' && '❌ Disconnected'}
                      </p>
                    </div>
                  </div>

                  {/* Unread Count */}
                  <div className="flex items-center space-x-3">
                    <div className="bg-blue-100 rounded-full p-2">
                      <span className="text-blue-600 text-sm">🔔</span>
                    </div>
                    <div>
                      <p className="text-sm font-medium text-gray-900">Unread</p>
                      <p className="text-xs text-gray-500">
                        {unreadCount} notifications
                      </p>
                    </div>
                  </div>

                  {/* API Status */}
                  <div className="flex items-center space-x-3">
                    <span className="w-3 h-3 rounded-full bg-green-500"></span>
                    <div>
                      <p className="text-sm font-medium text-gray-900">API</p>
                      <p className="text-xs text-gray-500">✅ Operational</p>
                    </div>
                  </div>
                </div>
              </div>
              
              {/* Test Panel Toggle */}
              <div className="flex-shrink-0">
                <Button
                  onClick={() => setShowNotificationTest(!showNotificationTest)}
                  variant={showNotificationTest ? "solid" : "outline"}
                  size="sm"
                  className="text-sm"
                >
                  {showNotificationTest ? '🔒 Hide' : '🧪 Test'} Panel
                </Button>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Notification Test Panel - NEW */}
      {showNotificationTest && (
        <div className="px-4 sm:px-0 mb-6">
          <NotificationTest />
        </div>
      )}

      {/* Stats Grid */}
      <div className="px-4 sm:px-0">
        <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
          {stats.map((stat) => (
            <div key={stat.label} className="bg-white overflow-hidden shadow rounded-lg">
              <div className="p-5">
                <div className="flex items-center">
                  <div className="flex-shrink-0">
                    <span className="text-2xl">{stat.icon}</span>
                  </div>
                  <div className="ml-5 w-0 flex-1">
                    <dl>
                      <dt className="text-sm font-medium text-gray-500 truncate">
                        {stat.label}
                      </dt>
                      <dd className="text-lg font-medium text-gray-900">
                        {stat.value}
                      </dd>
                    </dl>
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Quick Actions */}
      <div className="px-4 py-6 sm:px-0">
        <h2 className="text-lg leading-6 font-medium text-gray-900 mb-4">
          Quick Actions
        </h2>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          {quickActions.map((action) => (
            <Link
              key={action.title}
              to={action.link}
              className="relative rounded-lg border border-gray-300 bg-white px-6 py-5 shadow-sm flex items-center space-x-3 hover:border-gray-400 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500 transition-colors"
            >
              <div className={`flex-shrink-0 h-10 w-10 rounded-lg ${action.color} flex items-center justify-center text-white text-xl`}>
                {action.icon}
              </div>
              <div className="flex-1 min-w-0">
                <span className="absolute inset-0" aria-hidden="true" />
                <p className="text-sm font-medium text-gray-900">
                  {action.title}
                </p>
                <p className="text-sm text-gray-500 truncate">
                  {action.description}
                </p>
              </div>
            </Link>
          ))}
        </div>
      </div>

      {/* Recent Activity - Placeholder */}
      <div className="px-4 py-6 sm:px-0">
        <div className="bg-white shadow rounded-lg">
          <div className="px-4 py-5 sm:p-6">
            <h3 className="text-lg leading-6 font-medium text-gray-900 mb-4">
              Recent Activity
            </h3>
            <div className="text-center py-12">
              <span className="text-6xl">📊</span>
              <h3 className="mt-4 text-sm font-medium text-gray-900">
                No recent activity
              </h3>
              <p className="mt-1 text-sm text-gray-500">
                Start participating in the forum to see your activity here.
              </p>
              <div className="mt-6">
                <Link to="/forum">
                  <Button variant="primary">
                    Explore Forum
                  </Button>
                </Link>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Getting Started */}
      <div className="px-4 py-6 sm:px-0">
        <div className="bg-blue-50 border border-blue-200 rounded-lg p-6">
          <div className="flex">
            <div className="flex-shrink-0">
              <span className="text-3xl">🚀</span>
            </div>
            <div className="ml-3">
              <h3 className="text-sm font-medium text-blue-800">
                Getting Started with Student Portal
              </h3>
              <div className="mt-2 text-sm text-blue-700">
                <ul className="list-disc pl-5 space-y-1">
                  <li>Complete your profile setup</li>
                  <li>Join discussions in the forum</li>
                  <li>Share files in the media section</li>
                  <li>Connect with other students</li>
                  <li className="text-blue-600 font-medium">
                    ✨ Test real-time notifications above
                  </li>
                </ul>
              </div>
              <div className="mt-4">
                <div className="-mx-2 -my-1.5 flex">
                  <Link to="/profile">
                    <Button variant="ghost" size="sm" className="text-blue-800 hover:bg-blue-100">
                      Complete Profile
                    </Button>
                  </Link>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Dashboard;