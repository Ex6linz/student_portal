// src/components/Forum/PostDetail.jsx
import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import { useForum } from '../../context/ForumContext';
import { useAuth } from '../../context/AuthContext';
import Button from '../UI/Button';
import Alert from '../UI/Alert';
import CommentsList from './CommentsList';
import CreateCommentForm from './CreateCommentForm';

const PostDetail = () => {
  const { postId } = useParams();
  const { getPost, likePost, isLoading } = useForum();
  const { user } = useAuth();
  
  const [post, setPost] = useState(null);
  const [error, setError] = useState(null);
  const [showCreateComment, setShowCreateComment] = useState(false);
  const [refreshComments, setRefreshComments] = useState(0);
  const [isLiking, setIsLiking] = useState(false);

  const loadPost = async () => {
    const result = await getPost(postId);
    
    if (result.success) {
      setPost(result.data);
      setError(null);
    } else {
      setError(result.error);
    }
  };

  useEffect(() => {
    loadPost();
  }, [postId]);

  const handleCommentCreated = () => {
    setShowCreateComment(false);
    setRefreshComments(prev => prev + 1);
  };

  const handleLike = async () => {
    if (isLiking) return;
    
    setIsLiking(true);
    const result = await likePost(postId);
    
    if (result.success) {
      setPost(prevPost => ({
        ...prevPost,
        like_count: result.data.likes,
        liked_by_user: result.data.liked
      }));
    }
    
    setIsLiking(false);
  };

  const formatDate = (dateString) => {
    return new Date(dateString).toLocaleString();
  };

  if (isLoading && !post) {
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
          title="Error Loading Post"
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

  if (!post) {
    return (
      <div className="max-w-4xl mx-auto text-center py-12">
        <span className="text-6xl">❓</span>
        <h2 className="mt-4 text-xl font-medium text-gray-900">Post not found</h2>
        <p className="mt-2 text-gray-500">The post you're looking for doesn't exist.</p>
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
        <Link to={`/forum/topics/${post.topic_id}`} className="hover:text-gray-700">
          {post.topic?.title || 'Topic'}
        </Link>
        <span>›</span>
        <span className="text-gray-900 font-medium">Post #{post.id}</span>
      </nav>

      {/* Post Content */}
      <div className="bg-white shadow rounded-lg mb-6">
        <div className="px-6 py-6">
          {/* Post Header */}
          <div className="flex items-center justify-between mb-6">
            <div className="flex items-center space-x-3">
              <div className="h-12 w-12 rounded-full bg-blue-600 flex items-center justify-center text-white text-lg font-medium">
                {post.author_email?.[0]?.toUpperCase() || '?'}
              </div>
              <div>
                <div className="text-lg font-medium text-gray-900">
                  {post.author_email || 'Unknown User'}
                </div>
                <div className="text-sm text-gray-500">
                  <time>{formatDate(post.created_at)}</time>
                </div>
              </div>
            </div>
            <div className="flex items-center space-x-3">
              <Button
                variant={showCreateComment ? "outline" : "primary"}
                onClick={() => setShowCreateComment(!showCreateComment)}
              >
                {showCreateComment ? 'Cancel' : '💬 Comment'}
              </Button>
              <Link to={`/forum/topics/${post.topic_id}`}>
                <Button variant="outline">← Back to Topic</Button>
              </Link>
            </div>
          </div>

          {/* Post Content */}
          <div className="prose max-w-none mb-6">
            <div className="text-gray-900 whitespace-pre-wrap break-words text-lg leading-relaxed">
              {post.content}
            </div>
          </div>

          {/* Post Actions */}
          <div className="flex items-center justify-between pt-6 border-t border-gray-200">
            <div className="flex items-center space-x-4">
              {/* Like Button */}
              <button
                onClick={handleLike}
                disabled={isLiking || post.author_email === user?.email}
                className={`flex items-center space-x-2 px-4 py-2 rounded-md text-sm font-medium transition-colors ${
                  post.liked_by_user
                    ? 'bg-red-100 text-red-700 hover:bg-red-200'
                    : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
                } disabled:opacity-50 disabled:cursor-not-allowed`}
              >
                <span className="text-lg">{post.liked_by_user ? '❤️' : '🤍'}</span>
                <span>{post.like_count || 0}</span>
                <span>{post.liked_by_user ? 'Liked' : 'Like'}</span>
              </button>

              {/* Comments Count */}
              <div className="flex items-center space-x-2 text-sm text-gray-500">
                <span className="text-lg">💬</span>
                <span>{post.comments?.length || 0} comments</span>
              </div>
            </div>

            {/* Share Options */}
            <div className="flex items-center space-x-2">
              <button className="p-2 text-gray-400 hover:text-gray-600 rounded-full hover:bg-gray-100">
                <svg className="h-5 w-5" fill="currentColor" viewBox="0 0 20 20">
                  <path d="M15 8a3 3 0 10-2.977-2.63l-4.94 2.47a3 3 0 100 4.319l4.94 2.47a3 3 0 10.895-1.789l-4.94-2.47a3.027 3.027 0 000-.74l4.94-2.47C13.456 7.68 14.19 8 15 8z" />
                </svg>
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Create Comment Form */}
      {showCreateComment && (
        <div className="mb-6">
          <CreateCommentForm
            postId={postId}
            onCommentCreated={handleCommentCreated}
            onCancel={() => setShowCreateComment(false)}
          />
        </div>
      )}

      {/* Comments Section */}
      <div className="bg-white shadow rounded-lg">
        <div className="px-6 py-4 border-b border-gray-200">
          <h2 className="text-lg font-medium text-gray-900">
            Comments ({post.comments?.length || 0})
          </h2>
        </div>
        <CommentsList 
          postId={postId} 
          refreshTrigger={refreshComments}
          initialComments={post.comments}
        />
      </div>
    </div>
  );
};

export default PostDetail;