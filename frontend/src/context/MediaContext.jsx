// src/context/MediaContext.js
import React, { createContext, useContext, useState } from 'react';
import { mediaApi } from '../api/media';

const MediaContext = createContext(null);

export const useMedia = () => {
  const context = useContext(MediaContext);
  if (!context) {
    throw new Error('useMedia must be used within a MediaProvider');
  }
  return context;
};

export const MediaProvider = ({ children }) => {
  const [isLoading, setIsLoading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState({});

  // Upload file with progress tracking
  const uploadFile = async (file, purpose = 'other', onProgress = null) => {
    try {
      setIsLoading(true);
      
      // Validate file first
      const validation = mediaApi.validateFile(file);
      if (!validation.valid) {
        return { success: false, error: validation.error };
      }

      // Set up progress tracking
      const fileId = Math.random().toString(36).substr(2, 9);
      setUploadProgress(prev => ({ ...prev, [fileId]: 0 }));

      const progressCallback = (percent) => {
        setUploadProgress(prev => ({ ...prev, [fileId]: percent }));
        if (onProgress) {
          onProgress(percent);
        }
      };

      // Create modified FormData with progress callback
      const formData = new FormData();
      formData.append('file', file);
      formData.append('purpose', purpose);

      const data = await mediaApi.uploadFile(file, purpose);
      
      // Clean up progress tracking
      setUploadProgress(prev => {
        const newProgress = { ...prev };
        delete newProgress[fileId];
        return newProgress;
      });

      return { success: true, data };
    } catch (error) {
      console.error('Upload failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to upload file' 
      };
    } finally {
      setIsLoading(false);
    }
  };

  // Get media metadata
  const getMediaMeta = async (mediaId) => {
    try {
      const data = await mediaApi.getMediaMeta(mediaId);
      return { success: true, data };
    } catch (error) {
      console.error('Get media meta failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to load media' 
      };
    }
  };

  // List user's media files
  const listMedia = async (page = 1, pageSize = 20, purpose = null) => {
    try {
      setIsLoading(true);
      const data = await mediaApi.listMedia(page, pageSize, purpose);
      return { success: true, data };
    } catch (error) {
      console.error('List media failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to load media list' 
      };
    } finally {
      setIsLoading(false);
    }
  };

  // Get detailed media information
  const getMediaDetails = async (mediaId) => {
    try {
      setIsLoading(true);
      const data = await mediaApi.getMediaDetails(mediaId);
      return { success: true, data };
    } catch (error) {
      console.error('Get media details failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to load media details' 
      };
    } finally {
      setIsLoading(false);
    }
  };

  // Delete media file
  const deleteMedia = async (mediaId) => {
    try {
      setIsLoading(true);
      await mediaApi.deleteMedia(mediaId);
      return { success: true };
    } catch (error) {
      console.error('Delete media failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to delete media' 
      };
    } finally {
      setIsLoading(false);
    }
  };

  // Bulk upload multiple files
  const uploadMultipleFiles = async (files, purpose = 'other', onProgress = null) => {
    const results = [];
    const total = files.length;
    
    for (let i = 0; i < files.length; i++) {
      const file = files[i];
      const fileProgress = (i) => {
        const overallProgress = Math.round(((i / total) * 100));
        if (onProgress) {
          onProgress(overallProgress, i + 1, total);
        }
      };

      const result = await uploadFile(file, purpose, fileProgress);
      results.push({ file: file.name, ...result });
    }

    return {
      success: results.every(r => r.success),
      results,
      successCount: results.filter(r => r.success).length,
      failureCount: results.filter(r => !r.success).length
    };
  };

  const value = {
    isLoading,
    uploadProgress,
    uploadFile,
    getMediaMeta,
    listMedia,
    getMediaDetails,
    deleteMedia,
    uploadMultipleFiles,
    // Helper functions
    validateFile: mediaApi.validateFile,
    formatFileSize: mediaApi.formatFileSize,
    getFileIcon: mediaApi.getFileIcon,
  };

  return (
    <MediaContext.Provider value={value}>
      {children}
    </MediaContext.Provider>
  );
};