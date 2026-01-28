// src/pages/SettingsPage.js
import React, { useState, useEffect } from 'react';
import { useAuth } from '../context/AuthContext';
import { useNotifications } from '../context/NotificationsContext';
import Button from '../components/UI/Button';
import LoadingSpinner from '../components/UI/LoadingSpinner';

const SettingsPage = () => {
  const { user, logout } = useAuth();
  const { isConnected, getNotificationsByType, clearAllNotifications } = useNotifications();
  
  const [settings, setSettings] = useState({
    // Notification preferences
    emailNotifications: true,
    pushNotifications: true,
    forumNotifications: true,
    commentNotifications: true,
    likeNotifications: true,
    
    // Privacy settings
    publicProfile: true,
    showEmail: false,
    showLocation: true,
    
    // App preferences
    theme: 'light',
    language: 'en',
    timezone: 'UTC',
    
    // Forum settings
    postsPerPage: 10,
    autoRefresh: true,
    markAsRead: true
  });

  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState({ type: '', text: '' });

  // Load settings from localStorage or API
  useEffect(() => {
    const savedSettings = localStorage.getItem('userSettings');
    if (savedSettings) {
      try {
        const parsed = JSON.parse(savedSettings);
        setSettings(prev => ({ ...prev, ...parsed }));
      } catch (error) {
        console.error('Failed to load settings:', error);
      }
    }
  }, []);

  const handleToggle = (setting) => {
    setSettings(prev => ({
      ...prev,
      [setting]: !prev[setting]
    }));
  };

  const handleSelect = (setting, value) => {
    setSettings(prev => ({
      ...prev,
      [setting]: value
    }));
  };

  const handleSave = async () => {
    setSaving(true);
    setMessage({ type: '', text: '' });

    try {
      // Save to localStorage (in real app, you'd save to backend)
      localStorage.setItem('userSettings', JSON.stringify(settings));
      
      // Simulate API call
      await new Promise(resolve => setTimeout(resolve, 1000));
      
      setMessage({ type: 'success', text: 'Settings saved successfully!' });
    } catch (error) {
      setMessage({ type: 'error', text: 'Failed to save settings. Please try again.' });
    } finally {
      setSaving(false);
    }
  };

  const handleExportData = () => {
    const userData = {
      user: user,
      settings: settings,
      exportDate: new Date().toISOString(),
      notifications: getNotificationsByType ? getNotificationsByType() : []
    };

    const dataStr = JSON.stringify(userData, null, 2);
    const dataBlob = new Blob([dataStr], { type: 'application/json' });
    const url = URL.createObjectURL(dataBlob);
    
    const link = document.createElement('a');
    link.href = url;
    link.download = `student-portal-data-${new Date().toISOString().split('T')[0]}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    
    URL.revokeObjectURL(url);
    setMessage({ type: 'success', text: 'Data exported successfully!' });
  };

  const handleDeleteAccount = () => {
    const confirmation = window.confirm(
      'Are you absolutely sure you want to delete your account? This action cannot be undone. All your posts, comments, and data will be permanently deleted.'
    );
    
    if (confirmation) {
      const finalConfirmation = window.prompt(
        'To confirm account deletion, please type "DELETE" in capital letters:'
      );
      
      if (finalConfirmation === 'DELETE') {
        setMessage({ 
          type: 'error', 
          text: 'Account deletion is not implemented yet. Contact support if you need to delete your account.' 
        });
      }
    }
  };

  const ToggleSwitch = ({ enabled, onChange, label, description }) => (
    <div className="flex items-center justify-between py-3">
      <div className="flex-1">
        <h4 className="text-sm font-medium text-gray-900">{label}</h4>
        {description && <p className="text-sm text-gray-500">{description}</p>}
      </div>
      <button
        type="button"
        onClick={onChange}
        className={`relative inline-flex h-6 w-11 flex-shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out focus:outline-none focus:ring-2 focus:ring-blue-500 focus:ring-offset-2 ${
          enabled ? 'bg-blue-600' : 'bg-gray-200'
        }`}
      >
        <span
          className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
            enabled ? 'translate-x-5' : 'translate-x-0'
          }`}
        />
      </button>
    </div>
  );

  return (
    <div className="max-w-4xl mx-auto py-6 sm:px-6 lg:px-8">
      <div className="px-4 py-6 sm:px-0">
        {/* Header */}
        <div className="mb-8">
          <h1 className="text-3xl font-bold text-gray-900">Settings</h1>
          <p className="mt-2 text-gray-600">
            Manage your application preferences and account settings
          </p>
        </div>

        {/* Message Alert */}
        {message.text && (
          <div className={`mb-6 p-4 rounded-lg border ${
            message.type === 'success' ? 'bg-green-50 border-green-200 text-green-800' :
            message.type === 'error' ? 'bg-red-50 border-red-200 text-red-800' :
            'bg-blue-50 border-blue-200 text-blue-800'
          }`}>
            <div className="flex">
              <span className="text-xl mr-3">
                {message.type === 'success' ? '✅' : 
                 message.type === 'error' ? '❌' : 'ℹ️'}
              </span>
              <span>{message.text}</span>
            </div>
          </div>
        )}

        <div className="space-y-6">
          {/* Notification Settings */}
          <div className="bg-white shadow rounded-lg p-6">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-lg font-semibold text-gray-900">
                🔔 Notification Preferences
              </h3>
              <div className="flex items-center space-x-2">
                <span className={`w-2 h-2 rounded-full ${isConnected ? 'bg-green-500' : 'bg-red-500'}`}></span>
                <span className="text-sm text-gray-500">
                  {isConnected ? 'Connected' : 'Disconnected'}
                </span>
              </div>
            </div>
            
            <div className="space-y-1 divide-y divide-gray-200">
              <ToggleSwitch
                enabled={settings.emailNotifications}
                onChange={() => handleToggle('emailNotifications')}
                label="Email Notifications"
                description="Receive notifications via email"
              />
              <ToggleSwitch
                enabled={settings.pushNotifications}
                onChange={() => handleToggle('pushNotifications')}
                label="Push Notifications"
                description="Receive real-time browser notifications"
              />
              <ToggleSwitch
                enabled={settings.forumNotifications}
                onChange={() => handleToggle('forumNotifications')}
                label="Forum Activity"
                description="Get notified about new posts and topics"
              />
              <ToggleSwitch
                enabled={settings.commentNotifications}
                onChange={() => handleToggle('commentNotifications')}
                label="Comments & Replies"
                description="Get notified when someone replies to your posts"
              />
              <ToggleSwitch
                enabled={settings.likeNotifications}
                onChange={() => handleToggle('likeNotifications')}
                label="Likes & Reactions"
                description="Get notified when someone likes your content"
              />
            </div>
            
            <div className="mt-4 pt-4 border-t border-gray-200">
              <Button
                variant="outline"
                size="sm"
                onClick={clearAllNotifications}
              >
                Clear All Notifications
              </Button>
            </div>
          </div>

          {/* Privacy Settings */}
          <div className="bg-white shadow rounded-lg p-6">
            <h3 className="text-lg font-semibold text-gray-900 mb-4">
              🔒 Privacy Settings
            </h3>
            
            <div className="space-y-1 divide-y divide-gray-200">
              <ToggleSwitch
                enabled={settings.publicProfile}
                onChange={() => handleToggle('publicProfile')}
                label="Public Profile"
                description="Allow others to view your profile"
              />
              <ToggleSwitch
                enabled={settings.showEmail}
                onChange={() => handleToggle('showEmail')}
                label="Show Email Address"
                description="Display your email on your public profile"
              />
              <ToggleSwitch
                enabled={settings.showLocation}
                onChange={() => handleToggle('showLocation')}
                label="Show Location"
                description="Display your location on your profile"
              />
            </div>
          </div>

          {/* App Preferences */}
          <div className="bg-white shadow rounded-lg p-6">
            <h3 className="text-lg font-semibold text-gray-900 mb-4">
              ⚙️ App Preferences
            </h3>
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div>
                <label className="block text-sm font-medium text-gray-700 mb-2">
                  Theme
                </label>
                <select
                  value={settings.theme}
                  onChange={(e) => handleSelect('theme', e.target.value)}
                  className="w-full px-3 py-2 border border-gray-300 rounded-lg shadow-sm focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent"
                >
                  <option value="light">Light</option>
                  <option value="dark">Dark</option>
                  <option value="auto">Auto (System)</option>
                </select>
              </div>

              <div>
                <label className="block text-sm font-medium text-gray-700 mb-2">
                  Language
                </label>
                <select
                  value={settings.language}
                  onChange={(e) => handleSelect('language', e.target.value)}
                  className="w-full px-3 py-2 border border-gray-300 rounded-lg shadow-sm focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent"
                >
                  <option value="en">English</option>
                  <option value="pl">Polski</option>
                  <option value="es">Español</option>
                  <option value="fr">Français</option>
                </select>
              </div>

              <div>
                <label className="block text-sm font-medium text-gray-700 mb-2">
                  Posts per Page
                </label>
                <select
                  value={settings.postsPerPage}
                  onChange={(e) => handleSelect('postsPerPage', parseInt(e.target.value))}
                  className="w-full px-3 py-2 border border-gray-300 rounded-lg shadow-sm focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent"
                >
                  <option value={5}>5 posts</option>
                  <option value={10}>10 posts</option>
                  <option value={20}>20 posts</option>
                  <option value={50}>50 posts</option>
                </select>
              </div>

              <div>
                <label className="block text-sm font-medium text-gray-700 mb-2">
                  Timezone
                </label>
                <select
                  value={settings.timezone}
                  onChange={(e) => handleSelect('timezone', e.target.value)}
                  className="w-full px-3 py-2 border border-gray-300 rounded-lg shadow-sm focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-transparent"
                >
                  <option value="UTC">UTC</option>
                  <option value="Europe/Warsaw">Europe/Warsaw</option>
                  <option value="America/New_York">America/New_York</option>
                  <option value="Asia/Tokyo">Asia/Tokyo</option>
                </select>
              </div>
            </div>

            <div className="mt-6 space-y-1 divide-y divide-gray-200">
              <ToggleSwitch
                enabled={settings.autoRefresh}
                onChange={() => handleToggle('autoRefresh')}
                label="Auto-refresh Forum"
                description="Automatically refresh forum content"
              />
              <ToggleSwitch
                enabled={settings.markAsRead}
                onChange={() => handleToggle('markAsRead')}
                label="Auto-mark as Read"
                description="Automatically mark posts as read when viewing"
              />
            </div>
          </div>

          {/* Account Management */}
          <div className="bg-white shadow rounded-lg p-6">
            <h3 className="text-lg font-semibold text-gray-900 mb-4">
              👤 Account Management
            </h3>
            
            <div className="space-y-4">
              <div className="flex items-center justify-between p-4 bg-yellow-50 rounded-lg border border-yellow-200">
                <div>
                  <h4 className="font-medium text-yellow-900">Session Management</h4>
                  <p className="text-sm text-yellow-700">Log out from all devices</p>
                </div>
                <Button 
                  variant="outline" 
                  onClick={logout}
                  className="text-yellow-700 border-yellow-300 hover:bg-yellow-100"
                >
                  🚪 Logout Everywhere
                </Button>
              </div>

              <div className="flex items-center justify-between p-4 bg-red-50 rounded-lg border border-red-200">
                <div>
                  <h4 className="font-medium text-red-900">Delete Account</h4>
                  <p className="text-sm text-red-700">Permanently delete your account and all data</p>
                </div>
                <Button 
                  variant="outline" 
                  onClick={handleDeleteAccount}
                  className="text-red-700 border-red-300 hover:bg-red-100"
                >
                  🗑️ Delete Account
                </Button>
              </div>
            </div>
          </div>

          {/* System Information */}
          <div className="bg-white shadow rounded-lg p-6">
            <h3 className="text-lg font-semibold text-gray-900 mb-4">
              ℹ️ System Information
            </h3>
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
              <div className="space-y-2">
                <div className="flex justify-between">
                  <span className="text-gray-600">App Version:</span>
                  <span className="font-medium">v0.1.0</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-600">Last Login:</span>
                  <span className="font-medium">
                    {user?.last_login ? new Date(user.last_login).toLocaleString() : 'N/A'}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-600">Browser:</span>
                  <span className="font-medium">{navigator.userAgent.split(' ')[0]}</span>
                </div>
              </div>
              
              <div className="space-y-2">
                <div className="flex justify-between">
                  <span className="text-gray-600">API Status:</span>
                  <span className="font-medium text-green-600">✅ Online</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-600">WebSocket:</span>
                  <span className={`font-medium ${isConnected ? 'text-green-600' : 'text-red-600'}`}>
                    {isConnected ? '✅ Connected' : '❌ Disconnected'}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-gray-600">Storage Used:</span>
                  <span className="font-medium">
                    {Math.round(JSON.stringify(localStorage).length / 1024)} KB
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Save Button */}
          <div className="flex justify-end space-x-3 pt-6">
            <Button
              variant="outline"
              onClick={() => {
                // Reset to saved settings
                const savedSettings = localStorage.getItem('userSettings');
                if (savedSettings) {
                  setSettings(JSON.parse(savedSettings));
                }
                setMessage({ type: 'info', text: 'Settings reset to last saved state.' });
              }}
            >
              Reset Changes
            </Button>
            
            <Button
              onClick={handleSave}
              disabled={saving}
              className="min-w-32"
            >
              {saving ? (
                <>
                  <LoadingSpinner size="sm" className="mr-2" />
                  Saving...
                </>
              ) : (
                'Save Settings'
              )}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default SettingsPage;