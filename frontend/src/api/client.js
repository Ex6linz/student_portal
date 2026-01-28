// src/api/client.js
import axios from 'axios';

// Base API configuration - Remove /api/v1 since it's added by router prefixes
const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

// Create axios instance
const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 10000,
  headers: {
    'Content-Type': 'application/json',
  },
  withCredentials: true, // Important for cookies to work
});

// Token management
let accessToken = null;

export const setAccessToken = (token) => {
  accessToken = token;
  if (token) {
    apiClient.defaults.headers.common['Authorization'] = `Bearer ${token}`;
  } else {
    delete apiClient.defaults.headers.common['Authorization'];
  }
};

export const getAccessToken = () => accessToken;

// Initialize token from localStorage on app start
const initializeToken = () => {
  const savedToken = localStorage.getItem('access_token');
  if (savedToken) {
    setAccessToken(savedToken);
  }
};

// Request interceptor for auth
apiClient.interceptors.request.use(
  (config) => {
    // Add timestamp to prevent caching issues
    config.headers['X-Request-Time'] = new Date().getTime();
    return config;
  },
  (error) => {
    return Promise.reject(error);
  }
);

// Response interceptor for error handling
apiClient.interceptors.response.use(
  (response) => {
    return response;
  },
  async (error) => {
    const originalRequest = error.config;

    // Handle 401 unauthorized
    if (error.response?.status === 401 && !originalRequest._retry) {
      originalRequest._retry = true;

      // Try to refresh token
      try {
        await refreshAccessToken();
        // Retry the original request with new token
        return apiClient(originalRequest);
      } catch (refreshError) {
        // Refresh failed, redirect to login
        clearAuthData();
        window.location.href = '/login';
        return Promise.reject(refreshError);
      }
    }

    // Handle rate limiting
    if (error.response?.status === 429) {
      const retryAfter = error.response.headers['retry-after'] || 60;
      console.warn(`Rate limited. Retry after ${retryAfter} seconds`);
    }

    return Promise.reject(error);
  }
);

// Auth token refresh
const refreshAccessToken = async () => {
  try {
    const response = await axios.post(
      `${API_BASE_URL}/api/v1/auth/refresh`,
      {},
      {
        withCredentials: true, // Include refresh token cookie
      }
    );

    const { access_token } = response.data;
    setAccessToken(access_token);
    localStorage.setItem('access_token', access_token);
    
    return access_token;
  } catch (error) {
    console.error('Token refresh failed:', error);
    throw error;
  }
};

// Clear authentication data
const clearAuthData = () => {
  setAccessToken(null);
  localStorage.removeItem('access_token');
  localStorage.removeItem('user');
};

// Initialize on module load
initializeToken();

export { apiClient, refreshAccessToken, clearAuthData };
export default apiClient;

export const usersAPI = {
  // Get current user profile
  getCurrentUser: () => 
    apiClient.get('/users/me'),

  // Update current user profile
  updateCurrentUser: (userData) =>
    apiClient.patch('/users/me', userData),

  // Get public user profile
  getUserProfile: (userId) =>
    apiClient.get(`/users/${userId}`),

  // Password reset request
  forgotPassword: (email) =>
    apiClient.post('/users/forgot-password', { email }),

  // Resend email confirmation
  resendConfirmation: (email) =>
    apiClient.post('/users/resend-confirmation', { email }),

  // Confirm email with token
  confirmEmail: (token) =>
    apiClient.post('/users/confirm-email', { token }),

  // Reset password with token
  resetPassword: (token, newPassword) =>
    apiClient.post('/users/reset-password', { 
      token, 
      new_password: newPassword 
    }),
};