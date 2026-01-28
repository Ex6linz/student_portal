// src/components/Forum/TopicsList.jsx
import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { useForum } from '../../context/ForumContext';
import Button from '../UI/Button';
import Alert from '../UI/Alert';

const TopicsList = () => {
  const { getTopics, isLoading } = useForum();
  const [topics, setTopics] = useState([]);
  const [pagination, setPagination] = useState({});
  const [currentPage, setCurrentPage] = useState(1);
  const [error, setError] = useState(null);

  const loadTopics = async (page = 1) => {
    const result = await getTopics(page);
    
    if (result.success) {
      setTopics(result.data.items);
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
    loadTopics();
  }, []);

  const handlePageChange = (page) => {
    loadTopics(page);
  };

  const formatDate = (dateString) => {
    return new Date(dateString).toLocaleString();
  };

  if (isLoading && topics.length === 0) {
    return (
      <div className="flex justify-center items-center py-12">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600"></div>
      </div>
    );
  }

  return (
    <div>
      {/* Header */}
      <div className="flex justify-between items-center mb-6">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Forum Topics</h1>
          <p className="text-gray-600 mt-1">
            {pagination.total ? `${pagination.total} topics total` : 'Browse and join discussions'}
          </p>
        </div>
        <Link to="/forum/create-topic">
          <Button variant="primary">
            ➕ Create Topic
          </Button>
        </Link>
      </div>

      {error && (
        <Alert
          type="error"
          title="Error Loading Topics"
          message={error}
          onClose={() => setError(null)}
        />
      )}

      {/* Topics List */}
      {topics.length === 0 && !isLoading ? (
        <div className="text-center py-12 bg-white rounded-lg shadow">
          <span className="text-6xl">💬</span>
          <h3 className="mt-4 text-lg font-medium text-gray-900">No topics yet</h3>
          <p className="mt-2 text-gray-500">Be the first to start a discussion!</p>
          <div className="mt-6">
            <Link to="/forum/create-topic">
              <Button variant="primary">Create First Topic</Button>
            </Link>
          </div>
        </div>
      ) : (
        <div className="bg-white shadow rounded-lg overflow-hidden">
          <ul className="divide-y divide-gray-200">
            {topics.map((topic) => (
              <li key={topic.id} className="hover:bg-gray-50 transition-colors">
                <Link
                  to={`/forum/topics/${topic.id}`}
                  className="block px-6 py-4"
                >
                  <div className="flex items-center justify-between">
                    <div className="flex-1 min-w-0">
                      <h3 className="text-lg font-medium text-gray-900 truncate">
                        {topic.title}
                      </h3>
                      <div className="mt-1 flex items-center text-sm text-gray-500">
                        <span>By {topic.author_email || 'Unknown'}</span>
                        <span className="mx-2">•</span>
                        <time>{formatDate(topic.created_at)}</time>
                      </div>
                    </div>
                    <div className="flex items-center space-x-4 text-sm text-gray-500">
                      <div className="text-center">
                        <div className="font-medium text-gray-900">
                          {topic.posts_count || 0}
                        </div>
                        <div>Posts</div>
                      </div>
                      <div className="flex items-center">
                        <svg className="h-5 w-5 mr-1" fill="currentColor" viewBox="0 0 20 20">
                          <path fillRule="evenodd" d="M7.293 14.707a1 1 0 010-1.414L10.586 10 7.293 6.707a1 1 0 011.414-1.414l4 4a1 1 0 010 1.414l-4 4a1 1 0 01-1.414 0z" clipRule="evenodd" />
                        </svg>
                      </div>
                    </div>
                  </div>
                </Link>
              </li>
            ))}
          </ul>

          {/* Pagination */}
          {pagination.totalPages > 1 && (
            <div className="bg-white px-4 py-3 border-t border-gray-200 sm:px-6">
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
                      
                      {/* Page numbers */}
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
      )}
    </div>
  );
};

export default TopicsList;