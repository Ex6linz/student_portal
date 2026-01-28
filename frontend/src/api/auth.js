// src/api/auth.js

import apiClient, { setAccessToken, clearAuthData } from './client';

// Authentication API functions
export const authApi = {
  // Register new user
  register: async (userData) => {
    try {
      const response = await apiClient.post('/api/v1/auth/register', userData);
      
      // Auto-login after registration
      if (response.data.access_token) {
        setAccessToken(response.data.access_token);
        localStorage.setItem('access_token', response.data.access_token);
      }
      
      return response.data;
    } catch (error) {
      console.error('Registration error:', error);
      throw error;
    }
  },

  // Login user
  login: async (credentials) => {
    try {
      const response = await apiClient.post('/api/v1/auth/login', credentials);
      
      // Store access token
      if (response.data.access_token) {
        setAccessToken(response.data.access_token);
        localStorage.setItem('access_token', response.data.access_token);
      }
      
      return response.data;
    } catch (error) {
      console.error('Login error:', error);
      throw error;
    }
  },

  // Logout user
  logout: async () => {
    try {
      await apiClient.post('/api/v1/auth/logout');
    } catch (error) {
      console.error('Logout error:', error);
      // Continue with local cleanup even if API call fails
    } finally {
      clearAuthData();
    }
  },

  // Request password reset
  requestPasswordReset: async (email) => {
    try {
      const response = await apiClient.post('/api/v1/auth/password-reset', { email });
      return response.data;
    } catch (error) {
      console.error('Password reset request error:', error);
      throw error;
    }
  },

  // Confirm password reset with token
  confirmPasswordReset: async (token, newPassword) => {
    try {
      const response = await apiClient.post('/api/v1/auth/password-reset/confirm', {
        token,
        new_password: newPassword,
      });
      return response.data;
    } catch (error) {
      console.error('Password reset confirmation error:', error);
      throw error;
    }
  },

  // Request email confirmation
  requestEmailConfirmation: async (email) => {
    try {
      const response = await apiClient.post('/api/v1/auth/confirm/request', { email });
      return response.data;
    } catch (error) {
      console.error('Email confirmation request error:', error);
      throw error;
    }
  },

  // Confirm email with token
  confirmEmail: async (token) => {
    try {
      const response = await apiClient.post('/api/v1/auth/confirm-email', { token });
      return response.data;
    } catch (error) {
      console.error('Email confirmation error:', error);
      throw error;
    }
  },

  // Refresh access token
  refreshToken: async () => {
    try {
      const response = await apiClient.post('/api/v1/auth/refresh');
      
      if (response.data.access_token) {
        setAccessToken(response.data.access_token);
        localStorage.setItem('access_token', response.data.access_token);
      }
      
      return response.data;
    } catch (error) {
      console.error('Token refresh error:', error);
      clearAuthData();
      throw error;
    }
  },
};

export default authApi;