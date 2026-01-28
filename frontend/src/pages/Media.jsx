// src/pages/Media.js
import React, { useState } from 'react';
import { MediaProvider } from '../context/MediaContext';
import FileUpload from '../components/Media/FileUpload';
import MediaGallery from '../components/Media/MediaGallery';
import Button from '../components/UI/Button';

const Media = () => {
  const [showUpload, setShowUpload] = useState(false);
  const [refreshGallery, setRefreshGallery] = useState(0);

  const handleUploadComplete = (uploadedFiles) => {
    setShowUpload(false);
    setRefreshGallery(prev => prev + 1); // Trigger gallery refresh
  };

  return (
    <MediaProvider>
      <div className="max-w-7xl mx-auto py-6 sm:px-6 lg:px-8">
        <div className="px-4 py-6 sm:px-0">
          {/* Header */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between mb-8">
            <div>
              <h1 className="text-2xl font-bold text-gray-900">Media Library</h1>
              <p className="text-gray-600 mt-1">
                Upload, organize, and manage your files
              </p>
            </div>
            <div className="mt-4 sm:mt-0">
              <Button
                variant="primary"
                onClick={() => setShowUpload(!showUpload)}
              >
                {showUpload ? 'Cancel Upload' : '📎 Upload Files'}
              </Button>
            </div>
          </div>

          {/* Upload Section */}
          {showUpload && (
            <div className="mb-8">
              <div className="bg-white shadow rounded-lg">
                <div className="px-6 py-4 border-b border-gray-200">
                  <h2 className="text-lg font-medium text-gray-900">Upload New Files</h2>
                  <p className="text-sm text-gray-500 mt-1">
                    Drag and drop files or click to browse
                  </p>
                </div>
                <div className="p-6">
                  <FileUpload
                    purpose="other"
                    multiple={true}
                    accept="image/*"
                    onUploadComplete={handleUploadComplete}
                  />
                </div>
              </div>
            </div>
          )}

          {/* Media Gallery */}
          <div className="bg-white shadow rounded-lg">
            <div className="p-6">
              <MediaGallery key={refreshGallery} />
            </div>
          </div>

          {/* Quick Upload Areas */}
          <div className="mt-8 grid grid-cols-1 md:grid-cols-3 gap-6">
            <QuickUploadCard
              title="Avatar Images"
              description="Upload profile pictures"
              icon="👤"
              purpose="avatar"
              accept="image/*"
              onUploadComplete={() => setRefreshGallery(prev => prev + 1)}
            />
            <QuickUploadCard
              title="Post Media"
              description="Images for forum posts"
              icon="📝"
              purpose="post"
              accept="image/*"
              onUploadComplete={() => setRefreshGallery(prev => prev + 1)}
            />
            <QuickUploadCard
              title="Other Files"
              description="General file storage"
              icon="📁"
              purpose="other"
              accept="image/*"
              onUploadComplete={() => setRefreshGallery(prev => prev + 1)}
            />
          </div>
        </div>
      </div>
    </MediaProvider>
  );
};

// Quick upload card component
const QuickUploadCard = ({ title, description, icon, purpose, accept, onUploadComplete }) => {
  const [showUpload, setShowUpload] = useState(false);

  const handleUploadComplete = (files) => {
    setShowUpload(false);
    onUploadComplete(files);
  };

  return (
    <div className="bg-white shadow rounded-lg">
      <div className="p-6">
        <div className="flex items-center">
          <div className="text-2xl mr-3">{icon}</div>
          <div className="flex-1">
            <h3 className="text-lg font-medium text-gray-900">{title}</h3>
            <p className="text-sm text-gray-500">{description}</p>
          </div>
        </div>
        
        <div className="mt-4">
          {showUpload ? (
            <div>
              <FileUpload
                purpose={purpose}
                multiple={false}
                accept={accept}
                onUploadComplete={handleUploadComplete}
              />
              <div className="mt-3">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setShowUpload(false)}
                  className="w-full"
                >
                  Cancel
                </Button>
              </div>
            </div>
          ) : (
            <Button
              variant="outline"
              onClick={() => setShowUpload(true)}
              className="w-full"
            >
              Upload {title}
            </Button>
          )}
        </div>
      </div>
    </div>
  );
};

export default Media;