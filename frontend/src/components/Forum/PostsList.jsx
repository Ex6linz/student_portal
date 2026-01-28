// src/components/Forum/PostsList.jsx
import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { useForum } from '../../context/ForumContext';
import { useAuth } from '../../context/AuthContext';
import Button from '../UI/Button';
import Alert from '../UI/Alert';

const PostsList = ({ topicId, refreshTrigger, topic }) => {
  const { getTopicPosts, likePost, isLoading } = useForum();
  const { user } = useAuth();
  
  const [posts, setPosts] = useState([]);
  const [pagination, setPagination] = useState({});
  const [currentPage, setCurrentPage] = useState(1);
  const [error, setError] = useState(null);
  const [likingPosts, setLikingPosts] = useState(new Set());

  const loadPosts = async (page = 1) => {
    const result = await getTopicPosts(topicId, page);
    
    if (result.success) {
      setPosts(result.data.items);
      setPagination({
        total: result.data.total,
        page: result.data.page,
        pageSize: result.data.page_size,
        totalPages: result.data.total_pages,
      });
      setCurrentPage(page);
      setError(null);
    } else {
      setError(result.error);
    }
  };

  useEffect(() => {
    loadPosts();
  }, [topicId, refreshTrigger]);

  const handlePageChange = (page) => {
    loadPosts(page);
  };

  const handleLike = async (postId) => {
    if (likingPosts.has(postId)) return;
    
    setLikingPosts(prev => new Set([...prev, postId]));
    
    const result = await likePost(postId);
    
    if (result.success) {
      // Update the post in the list with new like data
      setPosts(prevPosts => 
        prevPosts.map(post => 
          post.id === postId 
            ? { 
                ...post, 
                like_count: result.data.likes,
                liked_by_user: result.data.liked 
              }
            : post
        )
      );
    }
    
    setLikingPosts(prev => {
      const newSet = new Set(prev);
      newSet.delete(postId);
      return newSet;
    });
  };

  const formatDate = (dateString) => {
    return new Date(dateString).toLocaleString();
  };

  if (error) {
    return (
      <Alert
        type="error"
        title="Error Loading Posts"
        message={error}
        onClose={() => setError(null)}
      />
    );
  }

  return (
    <div>
      {/* Posts */}
      {posts.length === 0 && !isLoading ? (
        <div className="bg-white shadow rounded-lg p-8 text-center">
          <span className="text-6xl">💭</span>
          <h3 className="mt-4 text-lg font-medium text-gray-900">No posts yet</h3>
          <p className="mt-2 text-gray-500">Be the first to reply to this topic!</p>
        </div>
      ) : (
        <div className="space-y-4">
          {posts.map((post, index) => (
            <div key={post.id} className="bg-white shadow rounded-lg overflow-hidden">
              <div className="px-6 py-4">
                {/* Post Header */}
                <div className="flex items-center justify-between mb-4">
                  <div className="flex items-center space-x-3">
                    <div className="h-10 w-10 rounded-full bg-blue-600 flex items-center justify-center text-white text-sm font-medium">
                      {post.author_email?.[0]?.toUpperCase() || '?'}
                    </div>
                    <div>
                      <div className="text-sm font-medium text-gray-900">
                        {post.author_email || 'Unknown User'}
                      </div>
                      <div className="text-xs text-gray-500">
                        <time>{formatDate(post.created_at)}</time>
                        {index === 0 && (
                          <span className="ml-2 inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-blue-100 text-blue-800">
                            Original Post
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                  <div className="text-sm text-gray-500">
                    #{index + 1 + (currentPage - 1) * (pagination.pageSize || 20)}
                  </div>
                </div>

                {/* Post Content */}
                <div className="prose max-w-none mb-4">
                  <div className="text-gray-900 whitespace-pre-wrap break-words">
                    {post.content}
                  </div>
                </div>

                {/* Post Actions */}
                <div className="flex items-center justify-between pt-4 border-t border-gray-200">
                  <div className="flex items-center space-x-4">
                    {/* Like Button */}
                    <button
                      onClick={() => handleLike(post.id)}
                      disabled={likingPosts.has(post.id) || post.author_email === user?.email}
                      className={`flex items-center space-x-1 px-3 py-1 rounded-md text-sm font-medium transition-colors ${
                        post.liked_by_user
                          ? 'bg-red-100 text-red-700 hover:bg-red-200'
                          : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
                      } disabled:opacity-50 disabled:cursor-not-allowed`}
                    >
                      <span>{post.liked_by_user ? '❤️' : '🤍'}</span>
                      <span>{post.like_count || 0}</span>
                      <span>{post.liked_by_user ? 'Liked' : 'Like'}</span>
                    </button>

                    {/* Comments Link */}
                    <Link
                      to={`/forum/posts/${post.id}`}
                      className="flex items-center space-x-1 px-3 py-1 rounded-md text-sm font-medium bg-gray-100 text-gray-700 hover:bg-gray-200 transition-colors"
                    >
                      <span>💬</span>
                      <span>{post.comments_count || 0}</span>
                      <span>Comments</span>
                    </Link>
                  </div>

                  {/* Share/More Options */}
                  <div className="flex items-center space-x-2">
                    <button className="p-2 text-gray-400 hover:text-gray-600 rounded-full hover:bg-gray-100">
                      <svg className="h-4 w-4" fill="currentColor" viewBox="0 0 20 20">
                        <path d="M6 10a2 2 0 11-4 0 2 2 0 014 0zM12 10a2 2 0 11-4 0 2 2 0 014 0zM16 12a2 2 0 100-4 2 2 0 000 4z" />
                      </svg>
                    </button>
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Loading indicator */}
      {isLoading && (
        <div className="flex justify-center items-center py-8">
          <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-600"></div>
        </div>
      )}

      {/* Pagination */}
      {pagination.totalPages > 1 && (
        <div className="mt-6 bg-white rounded-lg shadow px-4 py-3">
          <div className="flex items-center justify-between">
            <div className="flex-1 flex justify-between sm:hidden">
              <Button
                variant="outline"
                onClick={() => handlePageChange(currentPage - 1)}
                disabled={currentPage <= 1 || isLoading}
              >
                Previous
              </Button>
              <Button
                variant="outline"
                onClick={() => handlePageChange(currentPage + 1)}
                disabled={currentPage >= pagination.totalPages || isLoading}
              >
                Next
              </Button>
            </div>
            <div className="hidden sm:flex-1 sm:flex sm:items-center sm:justify-between">
              <div>
                <p className="text-sm text-gray-700">
                  Showing page{' '}
                  <span className="font-medium">{currentPage}</span> of{' '}
                  <span className="font-medium">{pagination.totalPages}</span>
                </p>
              </div>
              <div>
                <nav className="relative z-0 inline-flex rounded-md shadow-sm -space-x-px">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => handlePageChange(currentPage - 1)}
                    disabled={currentPage <= 1 || isLoading}
                    className="rounded-r-none"
                  >
                    Previous
                  </Button>
                  
                  {Array.from({ length: Math.min(pagination.totalPages, 5) }, (_, i) => {
                    let page;
                    if (pagination.totalPages <= 5) {
                      page = i + 1;
                    } else if (currentPage <= 3) {
                      page = i + 1;
                    } else if (currentPage >= pagination.totalPages - 2) {
                      page = pagination.totalPages - 4 + i;
                    } else {
                      page = currentPage - 2 + i;
                    }
                    
                    return (
                      <Button
                        key={page}
                        variant={page === currentPage ? "primary" : "outline"}
                        size="sm"
                        onClick={() => handlePageChange(page)}
                        disabled={isLoading}
                        className="rounded-none"
                      >
                        {page}
                      </Button>
                    );
                  })}
                  
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => handlePageChange(currentPage + 1)}
                    disabled={currentPage >= pagination.totalPages || isLoading}
                    className="rounded-l-none"
                  >
                    Next
                  </Button>
                </nav>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default PostsList;