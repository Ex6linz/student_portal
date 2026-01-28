// src/components/Media/MediaCard.js
import React from 'react';
import { useMedia } from '../../context/MediaContext';
import Button from '../UI/Button';

const MediaCard = ({ 
  media, 
  viewMode = 'grid', 
  selectable = false, 
  selected = false, 
  onSelect, 
  onView, 
  onDelete, 
  deleting = false 
}) => {
  const { formatFileSize, getFileIcon } = useMedia();

  const formatDate = (dateString) => {
    return new Date(dateString).toLocaleDateString();
  };

  const isImage = media.mime?.startsWith('image/');

  if (viewMode === 'list') {
    return (
      <div className={`bg-white rounded-lg border p-4 hover:shadow-md transition-shadow ${
        selected ? 'ring-2 ring-blue-500 border-blue-500' : ''
      }`}>
        <div className="flex items-center space-x-4">
          {/* Checkbox for selection */}
          {selectable && (
            <input
              type="checkbox"
              checked={selected}
              onChange={onSelect}
              className="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300 rounded"
            />
          )}

          {/* Thumbnail */}
          <div className="flex-shrink-0">
            {isImage ? (
              <img
                src={media.url}
                alt={media.filename}
                className="h-12 w-12 rounded-lg object-cover"
                loading="lazy"
              />
            ) : (
              <div className="h-12 w-12 rounded-lg bg-gray-100 flex items-center justify-center text-xl">
                {getFileIcon(media.mime)}
              </div>
            )}
          </div>

          {/* File Info */}
          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between">
              <p className="text-sm font-medium text-gray-900 truncate">
                {media.filename}
              </p>
              <div className="flex items-center space-x-2">
                <span className="text-xs text-gray-500">
                  {formatFileSize(media.size)}
                </span>
              </div>
            </div>
            <div className="flex items-center justify-between mt-1">
              <p className="text-xs text-gray-500">
                {formatDate(media.created_at)}
              </p>
              <div className="flex items-center space-x-1">
                {media.width && media.height && (
                  <span className="text-xs text-gray-400">
                    {media.width}×{media.height}
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* Actions */}
          <div className="flex items-center space-x-2">
            {!selectable && (
              <Button
                variant="outline"
                size="sm"
                onClick={onView}
              >
                View
              </Button>
            )}
            <Button
              variant="outline"
              size="sm"
              onClick={onDelete}
              disabled={deleting}
              className="text-red-600 hover:text-red-800"
            >
              {deleting ? '...' : 'Delete'}
            </Button>
          </div>
        </div>
      </div>
    );
  }

  // Grid view
  return (
    <div className={`group relative bg-white rounded-lg border hover:shadow-lg transition-all duration-200 overflow-hidden ${
      selected ? 'ring-2 ring-blue-500 border-blue-500' : ''
    }`}>
      {/* Checkbox for selection */}
      {selectable && (
        <div className="absolute top-2 left-2 z-10">
          <input
            type="checkbox"
            checked={selected}
            onChange={onSelect}
            className="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300 rounded shadow-sm"
          />
        </div>
      )}

      {/* Image/Icon */}
      <div className="aspect-square relative overflow-hidden">
        {isImage ? (
          <img
            src={media.url}
            alt={media.filename}
            className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-200"
            loading="lazy"
          />
        ) : (
          <div className="w-full h-full bg-gray-100 flex items-center justify-center text-4xl">
            {getFileIcon(media.mime)}
          </div>
        )}

        {/* Overlay with actions */}
        <div className="absolute inset-0 bg-black bg-opacity-0 group-hover:bg-opacity-50 transition-all duration-200 flex items-center justify-center opacity-0 group-hover:opacity-100">
          <div className="flex items-center space-x-2">
            {!selectable && (
              <Button
                variant="primary"
                size="sm"
                onClick={onView}
                className="bg-white text-gray-900 hover:bg-gray-100"
              >
                View
              </Button>
            )}
            <Button
              variant="primary"
              size="sm"
              onClick={onDelete}
              disabled={deleting}
              className="bg-red-600 text-white hover:bg-red-700"
            >
              {deleting ? '...' : 'Delete'}
            </Button>
          </div>
        </div>

        {/* File type badge */}
        {!isImage && (
          <div className="absolute top-2 right-2 bg-white bg-opacity-90 rounded px-2 py-1 text-xs font-medium text-gray-700">
            {media.mime?.split('/')[1]?.toUpperCase() || 'FILE'}
          </div>
        )}
      </div>

      {/* File info */}
      <div className="p-3">
        <div className="flex items-center justify-between">
          <p className="text-sm font-medium text-gray-900 truncate">
            {media.filename}
          </p>
          <span className="text-xs text-gray-500 ml-2">
            {formatFileSize(media.size)}
          </span>
        </div>
        
        <div className="flex items-center justify-between mt-1">
          <p className="text-xs text-gray-500">
            {formatDate(media.created_at)}
          </p>
          {media.width && media.height && (
            <span className="text-xs text-gray-400">
              {media.width}×{media.height}
            </span>
          )}
        </div>

        {/* Purpose badge */}
        <div className="mt-2">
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
        </div>
      </div>
    </div>
  );
};

export default MediaCard;