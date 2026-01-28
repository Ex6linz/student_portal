// src/context/SchoolContext.jsx
import React, { createContext, useContext, useState, useCallback } from 'react';
import { schoolsAPI } from '../api/schools';

const SchoolContext = createContext(null);

export const useSchool = () => {
  const context = useContext(SchoolContext);
  if (!context) {
    throw new Error('useSchool must be used within a SchoolProvider');
  }
  return context;
};

export const SchoolProvider = ({ children }) => {
  const [schools, setSchools] = useState([]);
  const [currentSchool, setCurrentSchool] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [pagination, setPagination] = useState({
    page: 1,
    totalPages: 0,
    total: 0,
  });

  // Fetch all schools
  const fetchSchools = useCallback(async (page = 1, search = null) => {
    setLoading(true);
    setError(null);
    try {
      const response = await schoolsAPI.listSchools(page, search);
      setSchools(response.data.items);
      setPagination({
        page: response.data.page,
        totalPages: response.data.total_pages,
        total: response.data.total,
      });
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to fetch schools');
      console.error('Error fetching schools:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  // Fetch single school details
  const fetchSchool = useCallback(async (schoolId) => {
    setLoading(true);
    setError(null);
    try {
      const response = await schoolsAPI.getSchool(schoolId);
      setCurrentSchool(response.data);
      return response.data;
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to fetch school');
      console.error('Error fetching school:', err);
      throw err;
    } finally {
      setLoading(false);
    }
  }, []);

  // Create a new school
  const createSchool = useCallback(async (schoolData) => {
    setLoading(true);
    setError(null);
    try {
      const response = await schoolsAPI.createSchool(schoolData);
      setSchools((prev) => [response.data, ...prev]);
      return response.data;
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to create school');
      throw err;
    } finally {
      setLoading(false);
    }
  }, []);

  // Join a school
  const joinSchool = useCallback(async (schoolId) => {
    try {
      const response = await schoolsAPI.joinSchool(schoolId);
      return response.data;
    } catch (err) {
      throw err;
    }
  }, []);

  // Leave a school
  const leaveSchool = useCallback(async (schoolId) => {
    try {
      await schoolsAPI.leaveSchool(schoolId);
    } catch (err) {
      throw err;
    }
  }, []);

  // Get school stats
  const fetchSchoolStats = useCallback(async (schoolId) => {
    try {
      const response = await schoolsAPI.getSchoolStats(schoolId);
      return response.data;
    } catch (err) {
      console.error('Error fetching school stats:', err);
      throw err;
    }
  }, []);

  const value = {
    schools,
    currentSchool,
    loading,
    error,
    pagination,
    fetchSchools,
    fetchSchool,
    createSchool,
    joinSchool,
    leaveSchool,
    fetchSchoolStats,
    setCurrentSchool,
  };

  return (
    <SchoolContext.Provider value={value}>
      {children}
    </SchoolContext.Provider>
  );
};

export default SchoolContext;
