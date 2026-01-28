// src/components/Forum/TopicDetail.js
import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import { useForum } from '../../context/ForumContext';
import Button from '../UI/Button';
import Alert from '../UI/Alert';
import PostsList from './PostsList';
import CreatePostForm from './CreatePostForm';

const TopicDetail = () => {
  const { topicId } = useParams();
  const { getTopic, isLoading } = useForum();
  
  const [topic, setTopic] = useState(null);
  const [error, setError] = useState(null);
  const [showCreatePost, setShowCreatePost] = useState(false);
  const [refreshPosts, setRefreshPosts] = useState(0);

  const loadTopic = async () => {
    const result = await getTopic(topicId);
    
    if (result.success) {
      setTopic(result.data);
      setError(null);
    } else {
      setError(result.error);
    }
  };

  useEffect(() => {
    loadTopic();
  }, [topicId]);

  const handlePostCreated = () => {
    setShowCreatePost(false);
    setRefreshPosts(prev => prev + 1); // Trigger posts refresh
  };

  const formatDate = (dateString) => {
    return new Date(dateString).toLocaleString();
  };

  if (isLoading && !topic) {
    return (
      <div className="flex justify-center items-center py-12">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600"></div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="max-w-4xl mx-auto">
        <Alert
          type="error"
          title="Error Loading Topic"
          message={error}
        />
        <div className="mt-4">
          <Link to="/forum">
            <Button variant="outline">← Back to Forum</Button>
          </Link>
        </div>
      </div>
    );
  }

  if (!topic) {
    return (
      <div className="max-w-4xl mx-auto text-center py-12">
        <span className="text-6xl">❓</span>
        <h2 className="mt-4 text-xl font-medium text-gray-900">Topic not found</h2>
        <p className="mt-2 text-gray-500">The topic you're looking for doesn't exist.</p>
        <div className="mt-6">
          <Link to="/forum">
            <Button variant="primary">← Back to Forum</Button>
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="max-w-6xl mx-auto">
      {/* Breadcrumb */}
      <nav className="mb-6 flex items-center space-x-2 text-sm text-gray-500">
        <Link to="/forum" className="hover:text-gray-700">Forum</Link>
        <span>›</span>
        <span className="text-gray-900 font-medium truncate">{topic.title}</span>
      </nav>

      {/* Topic Header */}
      <div className="bg-white shadow rounded-lg mb-6">
        <div className="px-6 py-6">
          <div className="flex items-start justify-between">
            <div className="flex-1 min-w-0">
              <h1 className="text-2xl font-bold text-gray-900 break-words">
                {topic.title}
              </h1>
              <div className="mt-2 flex items-center text-sm text-gray-500">
                <span>Started by {topic.author_email || 'Unknown'}</span>
                <span className="mx-2">•</span>
                <time>{formatDate(topic.created_at)}</time>
                {topic.posts && (
                  <>
                    <span className="mx-2">•</span>
                    <span>{topic.posts.length} posts</span>
                  </>
                )}
              </div>
            </div>
            <div className="flex items-center space-x-3">
              <Button
                variant={showCreatePost ? "outline" : "primary"}
                onClick={() => setShowCreatePost(!showCreatePost)}
              >
                {showCreatePost ? 'Cancel' : '💬 Reply'}
              </Button>
              <Link to="/forum">
                <Button variant="outline">← Back to Forum</Button>
              </Link>
            </div>
          </div>
        </div>
      </div>

      {/* Create Post Form */}
      {showCreatePost && (
        <div className="mb-6">
          <CreatePostForm
            topicId={topicId}
            onPostCreated={handlePostCreated}
            onCancel={() => setShowCreatePost(false)}
          />
        </div>
      )}

      {/* Posts List */}
      <PostsList 
        topicId={topicId} 
        refreshTrigger={refreshPosts}
        topic={topic}
      />
    </div>
  );
};

export default TopicDetail;