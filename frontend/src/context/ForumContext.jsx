// src/context/ForumContext.jsx
import React, { createContext, useContext, useState } from 'react';
import { forumApi } from '../api/forum';

const ForumContext = createContext(null);

export const useForum = () => {
  const context = useContext(ForumContext);
  if (!context) {
    throw new Error('useForum must be used within a ForumProvider');
  }
  return context;
};

export const ForumProvider = ({ children }) => {
  const [isLoading, setIsLoading] = useState(false);

  // Topics
  const getTopics = async (page = 1) => {
    try {
      setIsLoading(true);
      const data = await forumApi.getTopics(page);
      return { success: true, data };
    } catch (error) {
      console.error('Get topics failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to load topics' 
      };
    } finally {
      setIsLoading(false);
    }
  };

  const getTopic = async (topicId) => {
    try {
      setIsLoading(true);
      const data = await forumApi.getTopic(topicId);
      return { success: true, data };
    } catch (error) {
      console.error('Get topic failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to load topic' 
      };
    } finally {
      setIsLoading(false);
    }
  };

  const createTopic = async (topicData) => {
    try {
      setIsLoading(true);
      const data = await forumApi.createTopic(topicData);
      return { success: true, data };
    } catch (error) {
      console.error('Create topic failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to create topic' 
      };
    } finally {
      setIsLoading(false);
    }
  };

  // Posts
  const getTopicPosts = async (topicId, page = 1) => {
    try {
      setIsLoading(true);
      const data = await forumApi.getTopicPosts(topicId, page);
      return { success: true, data };
    } catch (error) {
      console.error('Get topic posts failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to load posts' 
      };
    } finally {
      setIsLoading(false);
    }
  };

  const getPost = async (postId) => {
    try {
      setIsLoading(true);
      const data = await forumApi.getPost(postId);
      return { success: true, data };
    } catch (error) {
      console.error('Get post failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to load post' 
      };
    } finally {
      setIsLoading(false);
    }
  };

  const createPost = async (topicId, postData) => {
    try {
      setIsLoading(true);
      const data = await forumApi.createPost(topicId, postData);
      return { success: true, data };
    } catch (error) {
      console.error('Create post failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to create post' 
      };
    } finally {
      setIsLoading(false);
    }
  };

  // Comments
  const getPostComments = async (postId, page = 1) => {
    try {
      setIsLoading(true);
      const data = await forumApi.getPostComments(postId, page);
      return { success: true, data };
    } catch (error) {
      console.error('Get post comments failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to load comments' 
      };
    } finally {
      setIsLoading(false);
    }
  };

  const createComment = async (postId, commentData) => {
    try {
      setIsLoading(true);
      const data = await forumApi.createComment(postId, commentData);
      return { success: true, data };
    } catch (error) {
      console.error('Create comment failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to create comment' 
      };
    } finally {
      setIsLoading(false);
    }
  };

  // Likes
  const likePost = async (postId) => {
    try {
      const data = await forumApi.likePost(postId);
      return { success: true, data };
    } catch (error) {
      console.error('Like post failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to like post' 
      };
    }
  };

  const getPostLikes = async (postId) => {
    try {
      const data = await forumApi.getPostLikes(postId);
      return { success: true, data };
    } catch (error) {
      console.error('Get post likes failed:', error);
      return { 
        success: false, 
        error: error.response?.data?.detail || 'Failed to load likes' 
      };
    }
  };

  const value = {
    isLoading,
    // Topics
    getTopics,
    getTopic,
    createTopic,
    // Posts
    getTopicPosts,
    getPost,
    createPost,
    // Comments
    getPostComments,
    createComment,
    // Likes
    likePost,
    getPostLikes,
  };

  return (
    <ForumContext.Provider value={value}>
      {children}
    </ForumContext.Provider>
  );
};