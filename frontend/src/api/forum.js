// src/api/forum.js - Fixed with consistent URL prefixes
import apiClient from './client';

// Forum API functions
export const forumApi = {
  // Topics
  getTopics: async (page = 1) => {
    try {
      const response = await apiClient.get(`/api/v1/forum/topics?page=${page}`);
      return response.data;
    } catch (error) {
      console.error('Get topics error:', error);
      throw error;
    }
  },

  getTopic: async (topicId) => {
    try {
      const response = await apiClient.get(`/api/v1/forum/topics/${topicId}`);
      return response.data;
    } catch (error) {
      console.error('Get topic error:', error);
      throw error;
    }
  },

  createTopic: async (topicData) => {
    try {
      const response = await apiClient.post('/api/v1/forum/topics', topicData);
      return response.data;
    } catch (error) {
      console.error('Create topic error:', error);
      throw error;
    }
  },

  // Posts - FIXED: Added missing /api/v1 prefix
  getTopicPosts: async (topicId, page = 1) => {
    try {
      const response = await apiClient.get(`/api/v1/forum/topics/${topicId}/posts?page=${page}`);
      return response.data;
    } catch (error) {
      console.error('Get topic posts error:', error);
      throw error;
    }
  },

  getPost: async (postId) => {
    try {
      const response = await apiClient.get(`/api/v1/forum/posts/${postId}`);
      return response.data;
    } catch (error) {
      console.error('Get post error:', error);
      throw error;
    }
  },

  // FIXED: This was the main issue - missing /api/v1 prefix
  createPost: async (topicId, postData) => {
    try {
      const response = await apiClient.post(`/api/v1/forum/topics/${topicId}/posts`, postData);
      return response.data;
    } catch (error) {
      console.error('Create post error:', error);
      throw error;
    }
  },

  // Comments - FIXED: Added missing /api/v1 prefix
  getPostComments: async (postId, page = 1) => {
    try {
      const response = await apiClient.get(`/api/v1/forum/posts/${postId}/comments?page=${page}`);
      return response.data;
    } catch (error) {
      console.error('Get post comments error:', error);
      throw error;
    }
  },

  createComment: async (postId, commentData) => {
    try {
      const response = await apiClient.post(`/api/v1/forum/posts/${postId}/comments`, commentData);
      return response.data;
    } catch (error) {
      console.error('Create comment error:', error);
      throw error;
    }
  },

  // Likes - FIXED: Added missing /api/v1 prefix
  likePost: async (postId) => {
    try {
      const response = await apiClient.post(`/api/v1/forum/posts/${postId}/like`);
      return response.data;
    } catch (error) {
      console.error('Like post error:', error);
      throw error;
    }
  },

  getPostLikes: async (postId) => {
    try {
      const response = await apiClient.get(`/api/v1/forum/posts/${postId}/likes`);
      return response.data;
    } catch (error) {
      console.error('Get post likes error:', error);
      throw error;
    }
  },
};

export default forumApi;