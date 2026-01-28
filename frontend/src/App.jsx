// src/App.jsx - Updated with real Profile and Settings pages
import React from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { NotificationsProvider } from './context/NotificationsContext';
import { ForumProvider } from './context/ForumContext';
import { MediaProvider } from './context/MediaContext';
import { SchoolProvider } from './context/SchoolContext';
import ProtectedRoute from './components/ProtectedRoute';
import BaseLayout from './components/Layout/BaseLayout';
import ToastNotifications from './components/Notifications/ToastNotifications';

// Auth Components
import LoginForm from './components/Auth/LoginForm';
import RegisterForm from './components/Auth/RegisterForm';
import ForgotPasswordForm from './components/Auth/ForgotPasswordForm';
import ResetPasswordForm from './components/Auth/ResetPasswordForm';

// Pages
import Dashboard from './pages/Dashboard';
import Forum from './pages/Forum';
import Media from './pages/Media';
import ProfilePage from './pages/ProfilePage';
import SettingsPage from './pages/SettingsPage';
import Schools from './pages/Schools';
import SchoolDetail from './pages/SchoolDetail';

// Forum Components
import CreateTopicForm from './components/Forum/CreateTopicForm';
import TopicDetail from './components/Forum/TopicDetail';
import PostDetail from './components/Forum/PostDetail';

// Import notification styles
import './styles/notifications.css';

// Conditional wrapper for notifications - only for authenticated users
const ConditionalNotifications = ({ children }) => {
  const { isAuthenticated } = useAuth();
  
  if (isAuthenticated) {
    return (
      <NotificationsProvider>
        {children}
        <ToastNotifications />
      </NotificationsProvider>
    );
  }
  
  return children;
};

function App() {
  return (
    <Router>
      <AuthProvider>
        <ConditionalNotifications>
          <ForumProvider>
            <MediaProvider>
              <SchoolProvider>
              <div className="App">
                <Routes>
                  <Route path="/" element={<BaseLayout />}>
                    {/* Public routes (redirect to dashboard if authenticated) */}
                    <Route
                      path="/login"
                      element={
                        <ProtectedRoute requireAuth={false}>
                          <LoginForm />
                        </ProtectedRoute>
                      }
                    />
                    <Route
                      path="/register"
                      element={
                        <ProtectedRoute requireAuth={false}>
                          <RegisterForm />
                        </ProtectedRoute>
                      }
                    />
                    <Route
                      path="/forgot-password"
                      element={
                        <ProtectedRoute requireAuth={false}>
                          <ForgotPasswordForm />
                        </ProtectedRoute>
                      }
                    />
                    <Route
                      path="/reset-password/:token"
                      element={
                        <ProtectedRoute requireAuth={false}>
                          <ResetPasswordForm />
                        </ProtectedRoute>
                      }
                    />

                    {/* Protected routes */}
                    <Route
                      path="/dashboard"
                      element={
                        <ProtectedRoute>
                          <Dashboard />
                        </ProtectedRoute>
                      }
                    />
                    
                    {/* Forum routes */}
                    <Route
                      path="/forum"
                      element={
                        <ProtectedRoute>
                          <Forum />
                        </ProtectedRoute>
                      }
                    />
                    <Route
                      path="/forum/create-topic"
                      element={
                        <ProtectedRoute>
                          <CreateTopicForm />
                        </ProtectedRoute>
                      }
                    />
                    <Route
                      path="/forum/topics/:topicId"
                      element={
                        <ProtectedRoute>
                          <TopicDetail />
                        </ProtectedRoute>
                      }
                    />
                    <Route
                      path="/forum/posts/:postId"
                      element={
                        <ProtectedRoute>
                          <PostDetail />
                        </ProtectedRoute>
                      }
                    />
                    
                    {/* Media routes */}
                    <Route
                      path="/media"
                      element={
                        <ProtectedRoute>
                          <Media />
                        </ProtectedRoute>
                      }
                    />

                    {/* School routes */}
                    <Route
                      path="/schools"
                      element={
                        <ProtectedRoute>
                          <Schools />
                        </ProtectedRoute>
                      }
                    />
                    <Route
                      path="/schools/:schoolId"
                      element={
                        <ProtectedRoute>
                          <SchoolDetail />
                        </ProtectedRoute>
                      }
                    />

                    {/* User routes */}
                    <Route
                      path="/profile"
                      element={
                        <ProtectedRoute>
                          <ProfilePage />
                        </ProtectedRoute>
                      }
                    />
                    <Route
                      path="/settings"
                      element={
                        <ProtectedRoute>
                          <SettingsPage />
                        </ProtectedRoute>
                      }
                    />

                    {/* Default redirects */}
                    <Route path="/" element={<Navigate to="/dashboard" replace />} />
                    <Route path="*" element={<Navigate to="/dashboard" replace />} />
                  </Route>
                </Routes>
              </div>
              </SchoolProvider>
            </MediaProvider>
          </ForumProvider>
        </ConditionalNotifications>
      </AuthProvider>
    </Router>
  );
}

export default App;