// src/components/Forum/CommentsList.jsx
import React, { useState, useEffect } from 'react';
import { useForum } from '../../context/ForumContext';
import Button from '../UI/Button';
import Alert from '../UI/Alert';

const CommentsList = ({ postId, refreshTrigger, initialComments = [] }) => {
  const { getPostComments, isLoading } = useForum();
  
  const [comments, setComments] = useState(initialComments);
  const [pagination, setPagination] = useState({});
  const [currentPage, setCurrentPage] = useState(1);
  const [error, setError] = useState(null);

  const loadComments = async (page = 1) => {
    const result = await getPostComments(postId, page);
    
    if (result.success) {
      setComments(result.data.items);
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
    if (refreshTrigger > 0) {
      loadComments(currentPage);
    }
  }, [refreshTrigger]);

  useEffect(() => {
    if (!initialComments || initialComments.length === 0) {
      loadComments();
    }
  }, [postId]);

  const handlePageChange = (page) => {
    loadComments(page);
  };

  const formatDate = (dateString) => {
    return new Date(dateString).toLocaleString();
  };

  if (error) {
    return (
      <div className="p-6">
        <Alert
          type="error"
          title="Error Loading Comments"
          message={error}
          onClose={() => setError(null)}
        />
      </div>
    );
  }

  return (
    <div>
      {/* Comments */}
      {comments.length === 0 && !isLoading ? (
        <div className="p-8 text-center">
          <span className="text-4xl">💭</span>
          <h3 className="mt-2 text-sm font-medium text-gray-900">No comments yet</h3>
          <p className="mt-1 text-sm text-gray-500">Be the first to comment on this post!</p>
        </div>
      ) : (
        <div className="divide-y divide-gray-200">
          {comments.map((comment, index) => (
            <div key={comment.id} className="p-6">
              <div className="flex space-x-3">
                {/* Avatar */}
                <div className="h-8 w-8 rounded-full bg-gray-400 flex items-center justify-center text-white text-sm font-medium">
                  {comment.author_email?.[0]?.toUpperCase() || '?'}
                </div>
                
                <div className="flex-1 min-w-0">
                  {/* Comment Header */}
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <span className="text-sm font-medium text-gray-900">
                        {comment.author_email || 'Unknown User'}
                      </span>
                      <span className="text-xs text-gray-500">
                        <time>{formatDate(comment.created_at)}</time>
                      </span>
                    </div>
                    <span className="text-xs text-gray-400">
                      #{index + 1 + (currentPage - 1) * (pagination.pageSize || 20)}
                    </span>
                  </div>
                  
                  {/* Comment Content */}
                  <div className="mt-2">
                    <div className="text-sm text-gray-900 whitespace-pre-wrap break-words">
                      {comment.content}
                    </div>
                  </div>
                  
                  {/* Comment Actions */}
                  <div className="mt-3 flex items-center space-x-4">
                    <button className="text-xs text-gray-500 hover:text-gray-700">
                      Reply
                    </button>
                    <button className="text-xs text-gray-500 hover:text-gray-700">
                      Share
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
          <div className="animate-spin rounded-full h-6 w-6 border-b-2 border-blue-600"></div>
        </div>
      )}

      {/* Pagination */}
      {pagination.totalPages > 1 && (
        <div className="px-6 py-4 border-t border-gray-200">
          <div className="flex items-center justify-between">
            <div className="flex-1 flex justify-between sm:hidden">
              <Button
                variant="outline"
                size="sm"
                onClick={() => handlePageChange(currentPage - 1)}
                disabled={currentPage <= 1 || isLoading}
              >
                Previous
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => handlePageChange(currentPage + 1)}
                disabled={currentPage >= pagination.totalPages || isLoading}
              >
                Next
              </Button>
            </div>
            <div className="hidden sm:flex-1 sm:flex sm:items-center sm:justify-between">
              <div>
                <p className="text-sm text-gray-700">
                  Page{' '}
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

export default CommentsList;