// src/components/Forum/CreatePostForm.jsx
import React, { useState } from 'react';
import { useForum } from '../../context/ForumContext';
import Button from '../UI/Button';
import Alert from '../UI/Alert';

const CreatePostForm = ({ topicId, onPostCreated, onCancel }) => {
  const { createPost, isLoading } = useForum();

  const [content, setContent] = useState('');
  const [error, setError] = useState('');
  const [alertMessage, setAlertMessage] = useState(null);

  const validateForm = () => {
    if (!content.trim()) {
      setError('Content is required');
      return false;
    }
    
    if (content.trim().length < 1) {
      setError('Content must be at least 1 character');
      return false;
    }

    setError('');
    return true;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setAlertMessage(null);

    if (!validateForm()) {
      return;
    }

    const result = await createPost(topicId, {
      content: content.trim(),
    });

    if (result.success) {
      setAlertMessage({
        type: 'success',
        title: 'Post Created!',
        message: 'Your post has been added to the topic.'
      });
      
      setContent('');
      
      // Notify parent component
      setTimeout(() => {
        onPostCreated();
      }, 1000);
    } else {
      setAlertMessage({
        type: 'error',
        title: 'Failed to Create Post',
        message: result.error
      });
    }
  };

  const handleContentChange = (e) => {
    setContent(e.target.value);
    if (error) {
      setError('');
    }
  };

  return (
    <div className="bg-white shadow rounded-lg">
      <div className="px-6 py-4 border-b border-gray-200">
        <h3 className="text-lg font-medium text-gray-900">Add Your Reply</h3>
      </div>

      <div className="p-6">
        {alertMessage && (
          <Alert
            type={alertMessage.type}
            title={alertMessage.title}
            message={alertMessage.message}
            onClose={() => setAlertMessage(null)}
          />
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-sm font-medium text-gray-700 mb-1">
              Your Reply
              <span className="text-red-500 ml-1">*</span>
            </label>
            <textarea
              value={content}
              onChange={handleContentChange}
              rows={6}
              className={`block w-full px-3 py-2 border rounded-md shadow-sm placeholder-gray-400 focus:outline-none focus:ring-1 sm:text-sm transition-colors duration-200 ${
                error
                  ? 'border-red-300 text-red-900 focus:ring-red-500 focus:border-red-500'
                  : 'border-gray-300 focus:ring-blue-500 focus:border-blue-500'
              }`}
              placeholder="Share your thoughts, ask questions, or contribute to the discussion..."
            />
            {error && (
              <p className="mt-1 text-sm text-red-600 flex items-center">
                <svg className="h-4 w-4 mr-1" fill="currentColor" viewBox="0 0 20 20">
                  <path fillRule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7 4a1 1 0 11-2 0 1 1 0 012 0zm-1-9a1 1 0 00-1 1v4a1 1 0 102 0V6a1 1 0 00-1-1z" clipRule="evenodd" />
                </svg>
                {error}
              </p>
            )}
            <p className="mt-1 text-sm text-gray-500">
              Write a helpful and constructive reply to contribute to the discussion.
            </p>
          </div>

          {/* Post Preview */}
          {content.trim() && (
            <div className="bg-gray-50 rounded-lg p-4 border">
              <h4 className="text-sm font-medium text-gray-700 mb-2">Preview:</h4>
              <div className="text-sm text-gray-900 whitespace-pre-wrap break-words">
                {content}
              </div>
            </div>
          )}

          {/* Guidelines */}
          <div className="bg-blue-50 border border-blue-200 rounded-lg p-4">
            <h4 className="text-sm font-medium text-blue-800 mb-2">
              💡 Posting Tips
            </h4>
            <ul className="text-sm text-blue-700 space-y-1">
              <li>• Be respectful and constructive</li>
              <li>• Stay on topic and add value to the discussion</li>
              <li>• Use clear language and proper formatting</li>
              <li>• Quote specific parts when responding to long posts</li>
            </ul>
          </div>

          <div className="flex justify-end space-x-3 pt-4 border-t border-gray-200">
            <Button
              type="button"
              variant="outline"
              onClick={onCancel}
              disabled={isLoading}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant="primary"
              loading={isLoading}
              disabled={isLoading || !content.trim()}
            >
              {isLoading ? 'Posting...' : 'Post Reply'}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
};

export default CreatePostForm;