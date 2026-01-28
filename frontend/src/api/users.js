// src/api/users.js
import apiClient from './client';

export const usersApi = {
  // Get current user profile
  getCurrentUser: async () => {
    try {
      const response = await apiClient.get('/api/v1/users/me');
      return response.data;
    } catch (error) {
      console.error('Get current user error:', error);
      throw error;
    }
  },

  // Update current user profile
  updateCurrentUser: async (userData) => {
    try {
      const response = await apiClient.patch('/api/v1/users/me', userData);
      return response.data;
    } catch (error) {
      console.error('Update current user error:', error);
      throw error;
    }
  },

  // Get public user profile
  getUserProfile: async (userId) => {
    try {
      const response = await apiClient.get(`/api/v1/users/${userId}`);
      return response.data;
    } catch (error) {
      console.error('Get user profile error:', error);
      throw error;
    }
  },

  // Request password reset
  forgotPassword: async (email) => {
    try {
      const response = await apiClient.post('/api/v1/users/forgot-password', { email });
      return response.data;
    } catch (error) {
      console.error('Forgot password error:', error);
      throw error;
    }
  },

  // Resend email confirmation
  resendConfirmation: async (email) => {
    try {
      const response = await apiClient.post('/api/v1/users/resend-confirmation', { email });
      return response.data;
    } catch (error) {
      console.error('Resend confirmation error:', error);
      throw error;
    }
  },

  // Confirm email
  confirmEmail: async (token) => {
    try {
      const response = await apiClient.post('/api/v1/users/confirm-email', { token });
      return response.data;
    } catch (error) {
      console.error('Confirm email error:', error);
      throw error;
    }
  },

  // Reset password
  resetPassword: async (token, newPassword) => {
    try {
      const response = await apiClient.post('/api/v1/users/reset-password', {
        token,
        new_password: newPassword,
      });
      return response.data;
    } catch (error) {
      console.error('Reset password error:', error);
      throw error;
    }
  },
};

export default usersApi;