// src/components/Media/MediaModal.js
import React, { useEffect } from 'react';
import { useMedia } from '../../context/MediaContext';
import Button from '../UI/Button';

const MediaModal = ({ media, onClose, onDelete }) => {
  const { formatFileSize, getFileIcon } = useMedia();

  useEffect(() => {
    const handleEscape = (e) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };

    document.addEventListener('keydown', handleEscape);
    document.body.style.overflow = 'hidden';

    return () => {
      document.removeEventListener('keydown', handleEscape);
      document.body.style.overflow = 'unset';
    };
  }, [onClose]);

  const formatDate = (dateString) => {
    return new Date(dateString).toLocaleString();
  };

  const isImage = media.mime?.startsWith('image/');

  const handleDownload = () => {
    const link = document.createElement('a');
    link.href = media.url;
    link.download = media.filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const handleCopyUrl = async () => {
    try {
      await navigator.clipboard.writeText(media.url);
      // You might want to show a toast notification here
    } catch (err) {
      console.error('Failed to copy URL:', err);
    }
  };

  return (
    <div className="fixed inset-0 z-50 overflow-y-auto">
      <div className="flex items-end justify-center min-h-screen pt-4 px-4 pb-20 text-center sm:block sm:p-0">
        {/* Background overlay */}
        <div 
          className="fixed inset-0 bg-gray-500 bg-opacity-75 transition-opacity"
          onClick={onClose}
        />

        {/* Modal positioning */}
        <span className="hidden sm:inline-block sm:align-middle sm:h-screen">&#8203;</span>

        {/* Modal content */}
        <div className="relative inline-block align-bottom bg-white rounded-lg px-4 pt-5 pb-4 text-left overflow-hidden shadow-xl transform transition-all sm:my-8 sm:align-middle sm:max-w-4xl sm:w-full sm:p-6">
          {/* Close button */}
          <div className="absolute top-0 right-0 pt-4 pr-4">
            <button
              type="button"
              className="bg-white rounded-md text-gray-400 hover:text-gray-600 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500"
              onClick={onClose}
            >
              <span className="sr-only">Close</span>
              <svg className="h-6 w-6" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
              </svg>
            </button>
          </div>

          <div className="sm:flex sm:items-start">
            {/* Media preview */}
            <div className="flex-1 mb-6 sm:mb-0 sm:mr-6">
              {isImage ? (
                <div className="relative">
                  <img
                    src={media.url}
                    alt={media.filename}
                    className="w-full h-auto rounded-lg shadow-lg max-h-96 object-contain"
                  />
                  {media.width && media.height && (
                    <div className="absolute bottom-2 left-2 bg-black bg-opacity-50 text-white px-2 py-1 rounded text-xs">
                      {media.width} × {media.height}
                    </div>
                  )}
                </div>
              ) : (
                <div className="flex flex-col items-center justify-center bg-gray-100 rounded-lg p-12">
                  <div className="text-6xl mb-4">
                    {getFileIcon(media.mime)}
                  </div>
                  <p className="text-lg font-medium text-gray-900 mb-2">
                    {media.filename}
                  </p>
                  <p className="text-sm text-gray-500">
                    {media.mime}
                  </p>
                </div>
              )}
            </div>

            {/* Media details */}
            <div className="sm:w-80">
              <h3 className="text-lg leading-6 font-medium text-gray-900 mb-4">
                File Details
              </h3>
              
              <dl className="space-y-3">
                <div>
                  <dt className="text-sm font-medium text-gray-500">Filename</dt>
                  <dd className="mt-1 text-sm text-gray-900 break-all">{media.filename}</dd>
                </div>
                
                <div>
                  <dt className="text-sm font-medium text-gray-500">Size</dt>
                  <dd className="mt-1 text-sm text-gray-900">{formatFileSize(media.size)}</dd>
                </div>
                
                <div>
                  <dt className="text-sm font-medium text-gray-500">Type</dt>
                  <dd className="mt-1 text-sm text-gray-900">{media.mime}</dd>
                </div>
                
                {media.width && media.height && (
                  <div>
                    <dt className="text-sm font-medium text-gray-500">Dimensions</dt>
                    <dd className="mt-1 text-sm text-gray-900">{media.width} × {media.height} pixels</dd>
                  </div>
                )}
                
                <div>
                  <dt className="text-sm font-medium text-gray-500">Purpose</dt>
                  <dd className="mt-1">
                    <span className={`inline-flex items-center px-2 py-1 rounded-full text-xs font-medium ${
                      media.purpose === 'avatar' 
                        ? 'bg-purple-100 text-purple-800'
                        : media.purpose === 'post'
                        ? 'bg-blue-100 text-blue-800'
                        : 'bg-gray-100 text-gray-800'
                    }`}>
                      {media.purpose === 'avatar' && '👤'}
                      {media.purpose === 'post' && '📝'}
                      {media.purpose === 'other' && '📁'}
                      <span className="ml-1 capitalize">{media.purpose}</span>
                    </span>
                  </dd>
                </div>
                
                <div>
                  <dt className="text-sm font-medium text-gray-500">Uploaded</dt>
                  <dd className="mt-1 text-sm text-gray-900">{formatDate(media.created_at)}</dd>
                </div>
                
                <div>
                  <dt className="text-sm font-medium text-gray-500">URL</dt>
                  <dd className="mt-1">
                    <div className="flex items-center space-x-2">
                      <input
                        type="text"
                        value={media.url}
                        readOnly
                        className="flex-1 text-xs text-gray-600 bg-gray-50 border border-gray-200 rounded px-2 py-1"
                      />
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={handleCopyUrl}
                      >
                        Copy
                      </Button>
                    </div>
                  </dd>
                </div>
              </dl>

              {/* Actions */}
              <div className="mt-6 space-y-3">
                <Button
                  variant="primary"
                  onClick={handleDownload}
                  className="w-full"
                >
                  📥 Download
                </Button>
                
                <Button
                  variant="outline"
                  onClick={handleCopyUrl}
                  className="w-full"
                >
                  🔗 Copy URL
                </Button>
                
                <Button
                  variant="outline"
                  onClick={onDelete}
                  className="w-full text-red-600 hover:text-red-800 hover:bg-red-50"
                >
                  🗑️ Delete File
                </Button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default MediaModal;