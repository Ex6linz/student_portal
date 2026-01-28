// src/pages/Forum.js
import React from 'react';
import { ForumProvider } from '../context/ForumContext';
import TopicsList from '../components/Forum/TopicsList';

const Forum = () => {
  return (
    <ForumProvider>
      <div className="max-w-7xl mx-auto py-6 sm:px-6 lg:px-8">
        <div className="px-4 py-6 sm:px-0">
          <TopicsList />
        </div>
      </div>
    </ForumProvider>
  );
};

export default Forum;