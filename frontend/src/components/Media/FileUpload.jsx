// src/components/Media/FileUpload.js
import React, { useState, useRef } from 'react';
import { useMedia } from '../../context/MediaContext';
import Button from '../UI/Button';
import Alert from '../UI/Alert';

const FileUpload = ({ purpose = 'other', onUploadComplete, multiple = false, accept = 'image/*' }) => {
  const { uploadFile, uploadMultipleFiles, validateFile, formatFileSize } = useMedia();
  const fileInputRef = useRef(null);
  
  const [isDragging, setIsDragging] = useState(false);
  const [selectedFiles, setSelectedFiles] = useState([]);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [alertMessage, setAlertMessage] = useState(null);

  const handleFileSelect = (files) => {
    const fileArray = Array.from(files);
    const validFiles = [];
    const errors = [];

    fileArray.forEach(file => {
      const validation = validateFile(file);
      if (validation.valid) {
        validFiles.push(file);
      } else {
        errors.push(`${file.name}: ${validation.error}`);
      }
    });

    if (errors.length > 0) {
      setAlertMessage({
        type: 'error',
        title: 'Invalid Files',
        message: errors.join('\n')
      });
    }

    if (validFiles.length > 0) {
      setSelectedFiles(validFiles);
      setAlertMessage(null);
    }
  };

  const handleInputChange = (e) => {
    if (e.target.files && e.target.files.length > 0) {
      handleFileSelect(e.target.files);
    }
  };

  const handleDragOver = (e) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = (e) => {
    e.preventDefault();
    setIsDragging(false);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragging(false);
    
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleFileSelect(e.dataTransfer.files);
    }
  };

  const handleUpload = async () => {
    if (selectedFiles.length === 0) return;

    setUploading(true);
    setUploadProgress(0);

    try {
      if (multiple && selectedFiles.length > 1) {
        // Multiple file upload
        const result = await uploadMultipleFiles(
          selectedFiles, 
          purpose, 
          (progress, current, total) => {
            setUploadProgress(progress);
          }
        );

        if (result.success) {
          setAlertMessage({
            type: 'success',
            title: 'Upload Complete',
            message: `Successfully uploaded ${result.successCount} files.`
          });
          setSelectedFiles([]);
          if (onUploadComplete) {
            onUploadComplete(result.results);
          }
        } else {
          setAlertMessage({
            type: 'error',
            title: 'Upload Failed',
            message: `${result.failureCount} files failed to upload.`
          });
        }
      } else {
        // Single file upload
        const result = await uploadFile(
          selectedFiles[0], 
          purpose, 
          (progress) => {
            setUploadProgress(progress);
          }
        );

        if (result.success) {
          setAlertMessage({
            type: 'success',
            title: 'Upload Complete',
            message: 'File uploaded successfully!'
          });
          setSelectedFiles([]);
          if (onUploadComplete) {
            onUploadComplete([result.data]);
          }
        } else {
          setAlertMessage({
            type: 'error',
            title: 'Upload Failed',
            message: result.error
          });
        }
      }
    } catch (error) {
      setAlertMessage({
        type: 'error',
        title: 'Upload Error',
        message: 'An unexpected error occurred during upload.'
      });
    } finally {
      setUploading(false);
      setUploadProgress(0);
    }
  };

  const removeFile = (index) => {
    setSelectedFiles(files => files.filter((_, i) => i !== index));
  };

  const clearFiles = () => {
    setSelectedFiles([]);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  return (
    <div className="w-full">
      {alertMessage && (
        <Alert
          type={alertMessage.type}
          title={alertMessage.title}
          message={alertMessage.message}
          onClose={() => setAlertMessage(null)}
        />
      )}

      {/* Drag & Drop Area */}
      <div
        className={`relative border-2 border-dashed rounded-lg p-6 text-center transition-colors ${
          isDragging
            ? 'border-blue-400 bg-blue-50'
            : 'border-gray-300 hover:border-gray-400'
        }`}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
      >
        <input
          ref={fileInputRef}
          type="file"
          accept={accept}
          multiple={multiple}
          onChange={handleInputChange}
          className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
          disabled={uploading}
        />

        <div className="space-y-2">
          <div className="text-4xl">📁</div>
          <div className="text-lg font-medium text-gray-900">
            {isDragging ? 'Drop files here' : 'Upload files'}
          </div>
          <div className="text-sm text-gray-500">
            Drag and drop files here, or click to select
          </div>
          <div className="text-xs text-gray-400">
            Supported: JPEG, PNG, WebP • Max size: 5MB
          </div>
        </div>
      </div>

      {/* Selected Files */}
      {selectedFiles.length > 0 && (
        <div className="mt-4">
          <div className="flex items-center justify-between mb-2">
            <h4 className="text-sm font-medium text-gray-900">
              Selected Files ({selectedFiles.length})
            </h4>
            <Button
              variant="outline"
              size="sm"
              onClick={clearFiles}
              disabled={uploading}
            >
              Clear All
            </Button>
          </div>

          <div className="space-y-2 max-h-48 overflow-y-auto">
            {selectedFiles.map((file, index) => (
              <div key={index} className="flex items-center justify-between p-3 bg-gray-50 rounded-lg">
                <div className="flex items-center space-x-3">
                  <div className="text-2xl">
                    {file.type.startsWith('image/') ? '🖼️' : '📄'}
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="text-sm font-medium text-gray-900 truncate">
                      {file.name}
                    </div>
                    <div className="text-xs text-gray-500">
                      {formatFileSize(file.size)}
                    </div>
                  </div>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => removeFile(index)}
                  disabled={uploading}
                  className="text-red-600 hover:text-red-800"
                >
                  ✕
                </Button>
              </div>
            ))}
          </div>

          {/* Upload Progress */}
          {uploading && (
            <div className="mt-4">
              <div className="flex justify-between text-sm text-gray-600 mb-1">
                <span>Uploading...</span>
                <span>{uploadProgress}%</span>
              </div>
              <div className="w-full bg-gray-200 rounded-full h-2">
                <div
                  className="bg-blue-600 h-2 rounded-full transition-all duration-300"
                  style={{ width: `${uploadProgress}%` }}
                />
              </div>
            </div>
          )}

          {/* Upload Button */}
          <div className="mt-4 flex justify-end">
            <Button
              variant="primary"
              onClick={handleUpload}
              disabled={uploading || selectedFiles.length === 0}
              loading={uploading}
            >
              {uploading ? 'Uploading...' : `Upload ${selectedFiles.length} file${selectedFiles.length > 1 ? 's' : ''}`}
            </Button>
          </div>
        </div>
      )}
    </div>
  );
};

export default FileUpload;