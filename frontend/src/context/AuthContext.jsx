// src/context/AuthContext.js

import React, { createContext, useContext, useState, useEffect } from 'react';
import { authApi } from '../api/auth';
import { usersApi } from '../api/users';

const AuthContext = createContext(null);

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isAuthenticated, setIsAuthenticated] = useState(false);

  // Initialize auth state on mount
  useEffect(() => {
    const initializeAuth = async () => {
      try {
        const savedToken = localStorage.getItem('access_token');
        const savedUser = localStorage.getItem('user');

        if (savedToken && savedUser) {
          // Try to fetch fresh user data to verify token is still valid
          const userData = await usersApi.getCurrentUser();
          setUser(userData);
          setIsAuthenticated(true);
          localStorage.setItem('user', JSON.stringify(userData));
        }
      } catch (error) {
        console.error('Auth initialization failed:', error);
        // Clear invalid auth data
        localStorage.removeItem('access_token');
        localStorage.removeItem('user');
        setUser(null);
        setIsAuthenticated(false);
      } finally {
        setIsLoading(false);
      }
    };

    initializeAuth();
  }, []);

  // Login function
  const login = async (credentials) => {
    try {
      setIsLoading(true);
      const authData = await authApi.login(credentials);
      
      // Fetch user profile after successful login
      const userData = await usersApi.getCurrentUser();
      
      setUser(userData);
      setIsAuthenticated(true);
      localStorage.setItem('user', JSON.stringify(userData));
      
      return { success: true, data: authData };
    } catch (error) {
      console.error('Login failed:', error);
      setUser(null);
      setIsAuthenticated(false);
      
      // Return user-friendly error message
      let errorMessage = 'Login failed. Please try again.';
      
      if (error.response?.status === 401) {
        errorMessage = 'Invalid email or password.';
      } else if (error.response?.status === 429) {
        errorMessage = 'Too many login attempts. Please try again later.';
      } else if (error.response?.data?.detail) {
        errorMessage = error.response.data.detail;
      }
      
      return { success: false, error: errorMessage };
    } finally {
      setIsLoading(false);
    }
  };

  // Register function
  const register = async (userData) => {
    try {
      setIsLoading(true);
      const authData = await authApi.register(userData);
      
      // Fetch user profile after successful registration
      const userProfile = await usersApi.getCurrentUser();
      
      setUser(userProfile);
      setIsAuthenticated(true);
      localStorage.setItem('user', JSON.stringify(userProfile));
      
      return { success: true, data: authData };
    } catch (error) {
      console.error('Registration failed:', error);
      
      let errorMessage = 'Registration failed. Please try again.';
      
      if (error.response?.status === 400) {
        errorMessage = error.response.data?.detail || 'Email already registered.';
      } else if (error.response?.data?.detail) {
        errorMessage = error.response.data.detail;
      }
      
      return { success: false, error: errorMessage };
    } finally {
      setIsLoading(false);
    }
  };

  // Logout function
  const logout = async () => {
    try {
      setIsLoading(true);
      await authApi.logout();
    } catch (error) {
      console.error('Logout error:', error);
      // Continue with local logout even if API call fails
    } finally {
      setUser(null);
      setIsAuthenticated(false);
      localStorage.removeItem('access_token');
      localStorage.removeItem('user');
      setIsLoading(false);
    }
  };

  // Update user profile
  const updateUser = (updatedUserData) => {
    setUser(updatedUserData);
    localStorage.setItem('user', JSON.stringify(updatedUserData));
  };

  // Request password reset
  const requestPasswordReset = async (email) => {
    try {
      const result = await authApi.requestPasswordReset(email);
      return { success: true, data: result };
    } catch (error) {
      console.error('Password reset request failed:', error);
      
      let errorMessage = 'Failed to send password reset email.';
      if (error.response?.data?.detail) {
        errorMessage = error.response.data.detail;
      }
      
      return { success: false, error: errorMessage };
    }
  };

  // Confirm password reset
  const confirmPasswordReset = async (token, newPassword) => {
    try {
      const result = await authApi.confirmPasswordReset(token, newPassword);
      return { success: true, data: result };
    } catch (error) {
      console.error('Password reset confirmation failed:', error);
      
      let errorMessage = 'Failed to reset password.';
      if (error.response?.data?.detail) {
        errorMessage = error.response.data.detail;
      }
      
      return { success: false, error: errorMessage };
    }
  };

  // Request email confirmation
  const requestEmailConfirmation = async (email) => {
    try {
      const result = await authApi.requestEmailConfirmation(email);
      return { success: true, data: result };
    } catch (error) {
      console.error('Email confirmation request failed:', error);
      
      let errorMessage = 'Failed to send confirmation email.';
      if (error.response?.data?.detail) {
        errorMessage = error.response.data.detail;
      }
      
      return { success: false, error: errorMessage };
    }
  };

  const value = {
    user,
    isLoading,
    isAuthenticated,
    login,
    register,
    logout,
    updateUser,
    requestPasswordReset,
    confirmPasswordReset,
    requestEmailConfirmation,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};