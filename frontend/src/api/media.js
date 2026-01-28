// src/api/media.js

import apiClient from './client';

export const mediaApi = {
  // Upload file
  uploadFile: async (file, purpose = 'other') => {
    try {
      const formData = new FormData();
      formData.append('file', file);
      formData.append('purpose', purpose);

      // POPRAWNY URL z /api/v1 prefix
      const response = await apiClient.post('/api/v1/media/', formData, {
        headers: {
          'Content-Type': 'multipart/form-data',
        },
      });
      
      return response.data;
    } catch (error) {
      console.error('Upload error:', error);
      throw error;
    }
  },

  // List media files
  listMedia: async (page = 1, pageSize = 20, purpose = null) => {
    try {
      let url = `/api/v1/media/?page=${page}&page_size=${pageSize}`;
      if (purpose) {
        url += `&purpose=${purpose}`;
      }
      
      const response = await apiClient.get(url);
      return response.data;
    } catch (error) {
      console.error('List media error:', error);
      throw error;
    }
  },

  // Get media metadata
  getMediaMeta: async (mediaId) => {
    try {
      const response = await apiClient.get(`/api/v1/media/${mediaId}`);
      return response.data;
    } catch (error) {
      console.error('Get media meta error:', error);
      throw error;
    }
  },

  // Get media details
  getMediaDetails: async (mediaId) => {
    try {
      const response = await apiClient.get(`/api/v1/media/${mediaId}/details`);
      return response.data;
    } catch (error) {
      console.error('Get media details error:', error);
      throw error;
    }
  },

  // Delete media
  deleteMedia: async (mediaId) => {
    try {
      const response = await apiClient.delete(`/api/v1/media/${mediaId}`);
      return response.data;
    } catch (error) {
      console.error('Delete media error:', error);
      throw error;
    }
  },

  // Download media
  downloadMedia: async (mediaId) => {
    try {
      const response = await apiClient.get(`/api/v1/media/${mediaId}/download`, {
        responseType: 'blob',
      });
      return response.data;
    } catch (error) {
      console.error('Download media error:', error);
      throw error;
    }
  },

  // Utility functions
  validateFile: (file) => {
    const maxSize = 5 * 1024 * 1024; // 5MB
    const allowedTypes = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];

    if (!file) {
      return { valid: false, error: 'No file selected' };
    }

    if (file.size > maxSize) {
      return { valid: false, error: 'File size must be less than 5MB' };
    }

    if (!allowedTypes.includes(file.type)) {
      return { valid: false, error: 'Only JPEG, PNG, WebP, and GIF files are allowed' };
    }

    return { valid: true };
  },

  formatFileSize: (bytes) => {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  },

  getFileIcon: (mimeType) => {
    if (!mimeType) return '📄';
    
    if (mimeType.startsWith('image/')) return '🖼️';
    if (mimeType.startsWith('video/')) return '🎥';
    if (mimeType.startsWith('audio/')) return '🎵';
    if (mimeType.includes('pdf')) return '📕';
    if (mimeType.includes('word')) return '📝';
    if (mimeType.includes('excel') || mimeType.includes('spreadsheet')) return '📊';
    if (mimeType.includes('powerpoint') || mimeType.includes('presentation')) return '📽️';
    if (mimeType.includes('zip') || mimeType.includes('rar') || mimeType.includes('tar')) return '📦';
    
    return '📄';
  },
};

export default mediaApi;