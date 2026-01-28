
// src/components/Layout/BaseLayout.js
import React from 'react';
import { Outlet } from 'react-router-dom';
import { useAuth } from '../../context/AuthContext';
import Navigation from './Navigation';
import ErrorBoundary from '../ErrorBoundary';

const BaseLayout = () => {
  const { isAuthenticated } = useAuth();

  return (
    <ErrorBoundary>
      <div className="min-h-screen bg-gray-50">
        {isAuthenticated && <Navigation />}
        
        <main className={isAuthenticated ? 'pt-16' : ''}>
          <Outlet />
        </main>
      </div>
    </ErrorBoundary>
  );
};

export default BaseLayout;