// src/components/Forum/CreateCommentForm.jsx
import React, { useState } from 'react';
import { useForum } from '../../context/ForumContext';
import Button from '../UI/Button';
import Alert from '../UI/Alert';

const CreateCommentForm = ({ postId, onCommentCreated, onCancel }) => {
  const { createComment, isLoading } = useForum();

  const [content, setContent] = useState('');
  const [error, setError] = useState('');
  const [alertMessage, setAlertMessage] = useState(null);

  const validateForm = () => {
    if (!content.trim()) {
      setError('Comment content is required');
      return false;
    }
    
    if (content.trim().length < 1) {
      setError('Comment must be at least 1 character');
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

    const result = await createComment(postId, {
      content: content.trim(),
    });

    if (result.success) {
      setAlertMessage({
        type: 'success',
        title: 'Comment Added!',
        message: 'Your comment has been posted successfully.'
      });
      
      setContent('');
      
      // Notify parent component
      setTimeout(() => {
        onCommentCreated();
      }, 1000);
    } else {
      setAlertMessage({
        type: 'error',
        title: 'Failed to Post Comment',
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
        <h3 className="text-lg font-medium text-gray-900">Add Comment</h3>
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
              Your Comment
              <span className="text-red-500 ml-1">*</span>
            </label>
            <textarea
              value={content}
              onChange={handleContentChange}
              rows={4}
              className={`block w-full px-3 py-2 border rounded-md shadow-sm placeholder-gray-400 focus:outline-none focus:ring-1 sm:text-sm transition-colors duration-200 ${
                error
                  ? 'border-red-300 text-red-900 focus:ring-red-500 focus:border-red-500'
                  : 'border-gray-300 focus:ring-blue-500 focus:border-blue-500'
              }`}
              placeholder="Share your thoughts or ask a question..."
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
              Keep it relevant and respectful.
            </p>
          </div>

          {/* Comment Preview */}
          {content.trim() && (
            <div className="bg-gray-50 rounded-lg p-3 border">
              <h4 className="text-sm font-medium text-gray-700 mb-2">Preview:</h4>
              <div className="text-sm text-gray-900 whitespace-pre-wrap break-words">
                {content}
              </div>
            </div>
          )}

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
              {isLoading ? 'Posting...' : 'Post Comment'}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
};

export default CreateCommentForm;