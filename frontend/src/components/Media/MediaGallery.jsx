// src/components/Media/MediaGallery.js
import React, { useState, useEffect } from 'react';
import { useMedia } from '../../context/MediaContext';
import Button from '../UI/Button';
import Alert from '../UI/Alert';
import MediaCard from './MediaCard';
import MediaModal from './MediaModal';

const MediaGallery = ({ purpose = null, selectable = false, onSelect = null }) => {
  const { listMedia, deleteMedia, isLoading } = useMedia();
  
  const [media, setMedia] = useState([]);
  const [pagination, setPagination] = useState({});
  const [currentPage, setCurrentPage] = useState(1);
  const [error, setError] = useState(null);
  const [selectedMedia, setSelectedMedia] = useState(new Set());
  const [viewMode, setViewMode] = useState('grid'); // 'grid' or 'list'
  const [filterPurpose, setFilterPurpose] = useState(purpose || 'all');
  const [selectedMediaItem, setSelectedMediaItem] = useState(null);
  const [deletingMedia, setDeletingMedia] = useState(new Set());

  const loadMedia = async (page = 1, filterBy = filterPurpose) => {
    const result = await listMedia(
      page, 
      20, 
      filterBy === 'all' ? null : filterBy
    );
    
    if (result.success) {
      setMedia(result.data.items);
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
    loadMedia();
  }, []);

  const handlePageChange = (page) => {
    loadMedia(page);
  };

  const handlePurposeFilter = (newPurpose) => {
    setFilterPurpose(newPurpose);
    setCurrentPage(1);
    loadMedia(1, newPurpose);
  };

  const handleMediaSelect = (mediaItem) => {
    if (!selectable) return;
    
    const newSelected = new Set(selectedMedia);
    if (newSelected.has(mediaItem.id)) {
      newSelected.delete(mediaItem.id);
    } else {
      newSelected.add(mediaItem.id);
    }
    setSelectedMedia(newSelected);
    
    if (onSelect) {
      onSelect(Array.from(newSelected));
    }
  };

  const handleMediaView = (mediaItem) => {
    if (!selectable) {
      setSelectedMediaItem(mediaItem);
    }
  };

  const handleMediaDelete = async (mediaId) => {
    if (window.confirm('Are you sure you want to delete this media file?')) {
      setDeletingMedia(prev => new Set([...prev, mediaId]));
      
      const result = await deleteMedia(mediaId);
      
      if (result.success) {
        // Remove from local state
        setMedia(prev => prev.filter(item => item.id !== mediaId));
        setSelectedMedia(prev => {
          const newSet = new Set(prev);
          newSet.delete(mediaId);
          return newSet;
        });
        // Update pagination total
        setPagination(prev => ({
          ...prev,
          total: prev.total - 1
        }));
      } else {
        setError(result.error);
      }
      
      setDeletingMedia(prev => {
        const newSet = new Set(prev);
        newSet.delete(mediaId);
        return newSet;
      });
    }
  };

  const formatDate = (dateString) => {
    return new Date(dateString).toLocaleDateString();
  };

  const purposeOptions = [
    { value: 'all', label: 'All Files', count: pagination.total },
    { value: 'avatar', label: 'Avatar', icon: '👤' },
    { value: 'post', label: 'Posts', icon: '📝' },
    { value: 'other', label: 'Other', icon: '📁' },
  ];

  if (error) {
    return (
      <Alert
        type="error"
        title="Error Loading Media"
        message={error}
        onClose={() => setError(null)}
      />
    );
  }

  return (
    <div>
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between mb-6">
        <div>
          <h2 className="text-xl font-semibold text-gray-900">Media Gallery</h2>
          <p className="text-sm text-gray-600 mt-1">
            {pagination.total ? `${pagination.total} files total` : 'Manage your uploaded files'}
          </p>
        </div>
        
        <div className="flex items-center space-x-3 mt-4 sm:mt-0">
          {/* View Mode Toggle */}
          <div className="flex items-center bg-gray-100 rounded-lg p-1">
            <button
              onClick={() => setViewMode('grid')}
              className={`p-2 rounded-md transition-colors ${
                viewMode === 'grid'
                  ? 'bg-white text-gray-900 shadow-sm'
                  : 'text-gray-600 hover:text-gray-900'
              }`}
            >
              <svg className="h-4 w-4" fill="currentColor" viewBox="0 0 20 20">
                <path d="M5 3a2 2 0 00-2 2v2a2 2 0 002 2h2a2 2 0 002-2V5a2 2 0 00-2-2H5zM5 11a2 2 0 00-2 2v2a2 2 0 002 2h2a2 2 0 002-2v-2a2 2 0 00-2-2H5zM11 5a2 2 0 012-2h2a2 2 0 012 2v2a2 2 0 01-2 2h-2a2 2 0 01-2-2V5zM11 13a2 2 0 012-2h2a2 2 0 012 2v2a2 2 0 01-2 2h-2a2 2 0 01-2-2v-2z" />
              </svg>
            </button>
            <button
              onClick={() => setViewMode('list')}
              className={`p-2 rounded-md transition-colors ${
                viewMode === 'list'
                  ? 'bg-white text-gray-900 shadow-sm'
                  : 'text-gray-600 hover:text-gray-900'
              }`}
            >
              <svg className="h-4 w-4" fill="currentColor" viewBox="0 0 20 20">
                <path d="M3 4a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1zM3 8a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1zM3 12a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1zM3 16a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1z" />
              </svg>
            </button>
          </div>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap gap-2 mb-6">
        {purposeOptions.map((option) => (
          <button
            key={option.value}
            onClick={() => handlePurposeFilter(option.value)}
            className={`inline-flex items-center px-3 py-1 rounded-full text-sm font-medium transition-colors ${
              filterPurpose === option.value
                ? 'bg-blue-100 text-blue-800'
                : 'bg-gray-100 text-gray-700 hover:bg-gray-200'
            }`}
          >
            {option.icon && <span className="mr-1">{option.icon}</span>}
            {option.label}
          </button>
        ))}
      </div>

      {/* Selected Items Info */}
      {selectable && selectedMedia.size > 0 && (
        <div className="bg-blue-50 border border-blue-200 rounded-lg p-4 mb-6">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-blue-800">
              {selectedMedia.size} file{selectedMedia.size > 1 ? 's' : ''} selected
            </span>
            <Button
              variant="outline"
              size="sm"
              onClick={() => setSelectedMedia(new Set())}
            >
              Clear Selection
            </Button>
          </div>
        </div>
      )}

      {/* Media Grid/List */}
      {media.length === 0 && !isLoading ? (
        <div className="text-center py-12 bg-white rounded-lg border-2 border-dashed border-gray-300">
          <span className="text-6xl">📁</span>
          <h3 className="mt-4 text-lg font-medium text-gray-900">No media files</h3>
          <p className="mt-2 text-gray-500">Upload some files to get started.</p>
        </div>
      ) : (
        <div className={`${
          viewMode === 'grid' 
            ? 'grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-4' 
            : 'space-y-3'
        }`}>
          {media.map((item) => (
            <MediaCard
              key={item.id}
              media={item}
              viewMode={viewMode}
              selectable={selectable}
              selected={selectedMedia.has(item.id)}
              onSelect={() => handleMediaSelect(item)}
              onView={() => handleMediaView(item)}
              onDelete={() => handleMediaDelete(item.id)}
              deleting={deletingMedia.has(item.id)}
            />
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
        <div className="mt-8 flex items-center justify-between">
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
      )}

      {/* Media Modal */}
      {selectedMediaItem && (
        <MediaModal
          media={selectedMediaItem}
          onClose={() => setSelectedMediaItem(null)}
          onDelete={() => {
            handleMediaDelete(selectedMediaItem.id);
            setSelectedMediaItem(null);
          }}
        />
      )}
    </div>
  );
};

export default MediaGallery;