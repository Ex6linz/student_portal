// src/components/Forum/CreateTopicForm.jsx
import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useForum } from '../../context/ForumContext';
import Button from '../UI/Button';
import Input from '../UI/Input';
import Alert from '../UI/Alert';

const CreateTopicForm = () => {
  const { createTopic, isLoading } = useForum();
  const navigate = useNavigate();

  const [formData, setFormData] = useState({
    title: '',
    content: '',
  });
  const [errors, setErrors] = useState({});
  const [alertMessage, setAlertMessage] = useState(null);

  const validateForm = () => {
    const newErrors = {};

    if (!formData.title.trim()) {
      newErrors.title = 'Title is required';
    } else if (formData.title.length < 10) {
      newErrors.title = 'Title must be at least 10 characters';
    } else if (formData.title.length > 120) {
      newErrors.title = 'Title must be less than 120 characters';
    }

    if (!formData.content.trim()) {
      newErrors.content = 'Content is required';
    } else if (formData.content.length < 20) {
      newErrors.content = 'Content must be at least 20 characters';
    }

    setErrors(newErrors);
    return Object.keys(newErrors).length === 0;
  };

  const handleInputChange = (e) => {
    const { name, value } = e.target;
    setFormData(prev => ({
      ...prev,
      [name]: value
    }));

    // Clear error when user starts typing
    if (errors[name]) {
      setErrors(prev => ({
        ...prev,
        [name]: ''
      }));
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setAlertMessage(null);

    if (!validateForm()) {
      return;
    }

    const result = await createTopic({
      title: formData.title.trim(),
      content: formData.content.trim(),
    });

    if (result.success) {
      setAlertMessage({
        type: 'success',
        title: 'Topic Created!',
        message: 'Your topic has been created successfully.'
      });
      
      // Redirect to the new topic after a short delay
      setTimeout(() => {
        navigate(`/forum/topics/${result.data.id}`);
      }, 1500);
    } else {
      setAlertMessage({
        type: 'error',
        title: 'Failed to Create Topic',
        message: result.error
      });
    }
  };

  const handleCancel = () => {
    navigate('/forum');
  };

  return (
    <div className="max-w-4xl mx-auto">
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-gray-900">Create New Topic</h1>
        <p className="text-gray-600 mt-1">Start a new discussion in the forum</p>
      </div>

      <div className="bg-white shadow rounded-lg">
        <div className="px-6 py-4 border-b border-gray-200">
          <h2 className="text-lg font-medium text-gray-900">Topic Details</h2>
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

          <form onSubmit={handleSubmit} className="space-y-6">
            <Input
              label="Topic Title"
              type="text"
              name="title"
              value={formData.title}
              onChange={handleInputChange}
              error={errors.title}
              required
              placeholder="Enter a descriptive title for your topic"
              helperText="10-120 characters. Make it clear and engaging!"
            />

            <div>
              <label className="block text-sm font-medium text-gray-700 mb-1">
                Content
                <span className="text-red-500 ml-1">*</span>
              </label>
              <textarea
                name="content"
                value={formData.content}
                onChange={handleInputChange}
                rows={8}
                className={`block w-full px-3 py-2 border rounded-md shadow-sm placeholder-gray-400 focus:outline-none focus:ring-1 sm:text-sm transition-colors duration-200 ${
                  errors.content
                    ? 'border-red-300 text-red-900 focus:ring-red-500 focus:border-red-500'
                    : 'border-gray-300 focus:ring-blue-500 focus:border-blue-500'
                }`}
                placeholder="Write your topic content here. You can share your thoughts, ask questions, or start a discussion..."
              />
              {errors.content && (
                <p className="mt-1 text-sm text-red-600 flex items-center">
                  <svg className="h-4 w-4 mr-1" fill="currentColor" viewBox="0 0 20 20">
                    <path fillRule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7 4a1 1 0 11-2 0 1 1 0 012 0zm-1-9a1 1 0 00-1 1v4a1 1 0 102 0V6a1 1 0 00-1-1z" clipRule="evenodd" />
                  </svg>
                  {errors.content}
                </p>
              )}
              <p className="mt-1 text-sm text-gray-500">
                Minimum 20 characters. Use Markdown for formatting.
              </p>
            </div>

            {/* Guidelines */}
            <div className="bg-blue-50 border border-blue-200 rounded-lg p-4">
              <h3 className="text-sm font-medium text-blue-800 mb-2">
                📝 Posting Guidelines
              </h3>
              <ul className="text-sm text-blue-700 space-y-1">
                <li>• Be respectful and constructive in your discussions</li>
                <li>• Choose a clear, descriptive title</li>
                <li>• Provide enough context for others to understand and respond</li>
                <li>• Search existing topics before creating duplicates</li>
              </ul>
            </div>

            <div className="flex justify-end space-x-3 pt-6 border-t border-gray-200">
              <Button
                type="button"
                variant="outline"
                onClick={handleCancel}
                disabled={isLoading}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                loading={isLoading}
                disabled={isLoading}
              >
                {isLoading ? 'Creating Topic...' : 'Create Topic'}
              </Button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
};

export default CreateTopicForm;