// src/api/schools.js
import apiClient from './client';

const BASE_PATH = '/api/v1/schools';

export const schoolsAPI = {
  // ═══════════════════════════════════════════════════════════════════════════════
  //                               SCHOOLS
  // ═══════════════════════════════════════════════════════════════════════════════

  // List all schools with optional search
  listSchools: (page = 1, search = null) => {
    const params = { page };
    if (search) params.search = search;
    return apiClient.get(BASE_PATH, { params });
  },

  // Get school details
  getSchool: (schoolId) =>
    apiClient.get(`${BASE_PATH}/${schoolId}`),

  // Create a new school
  createSchool: (schoolData) =>
    apiClient.post(BASE_PATH, schoolData),

  // Update school
  updateSchool: (schoolId, schoolData) =>
    apiClient.patch(`${BASE_PATH}/${schoolId}`, schoolData),

  // Get school statistics
  getSchoolStats: (schoolId) =>
    apiClient.get(`${BASE_PATH}/${schoolId}/stats`),

  // ═══════════════════════════════════════════════════════════════════════════════
  //                               MEMBERSHIP
  // ═══════════════════════════════════════════════════════════════════════════════

  // Join a school (request membership)
  joinSchool: (schoolId) =>
    apiClient.post(`${BASE_PATH}/${schoolId}/join`),

  // Leave a school
  leaveSchool: (schoolId) =>
    apiClient.delete(`${BASE_PATH}/${schoolId}/leave`),

  // List school members
  listMembers: (schoolId, statusFilter = null) => {
    const params = {};
    if (statusFilter) params.status = statusFilter;
    return apiClient.get(`${BASE_PATH}/${schoolId}/members`, { params });
  },

  // Update member status/role (admin only)
  updateMember: (schoolId, userId, memberData) =>
    apiClient.patch(`${BASE_PATH}/${schoolId}/members/${userId}`, memberData),

  // ═══════════════════════════════════════════════════════════════════════════════
  //                               CATEGORIES
  // ═══════════════════════════════════════════════════════════════════════════════

  // List forum categories
  listCategories: (schoolId) =>
    apiClient.get(`${BASE_PATH}/${schoolId}/categories`),

  // Create category (admin only)
  createCategory: (schoolId, categoryData) =>
    apiClient.post(`${BASE_PATH}/${schoolId}/categories`, categoryData),

  // ═══════════════════════════════════════════════════════════════════════════════
  //                               NOTES
  // ═══════════════════════════════════════════════════════════════════════════════

  // List notes in a school
  listNotes: (schoolId, page = 1, subject = null) => {
    const params = { page };
    if (subject) params.subject = subject;
    return apiClient.get(`${BASE_PATH}/${schoolId}/notes`, { params });
  },

  // Get note details
  getNote: (schoolId, noteId) =>
    apiClient.get(`${BASE_PATH}/${schoolId}/notes/${noteId}`),

  // Create a note
  createNote: (schoolId, noteData) =>
    apiClient.post(`${BASE_PATH}/${schoolId}/notes`, noteData),

  // Update a note
  updateNote: (schoolId, noteId, noteData) =>
    apiClient.patch(`${BASE_PATH}/${schoolId}/notes/${noteId}`, noteData),

  // Delete a note
  deleteNote: (schoolId, noteId) =>
    apiClient.delete(`${BASE_PATH}/${schoolId}/notes/${noteId}`),

  // ═══════════════════════════════════════════════════════════════════════════════
  //                           TUTORING SESSIONS
  // ═══════════════════════════════════════════════════════════════════════════════

  // List tutoring sessions
  listTutoringSessions: (schoolId, page = 1, filters = {}) => {
    const params = { page, ...filters };
    return apiClient.get(`${BASE_PATH}/${schoolId}/tutoring`, { params });
  },

  // Get tutoring session details
  getTutoringSession: (schoolId, sessionId) =>
    apiClient.get(`${BASE_PATH}/${schoolId}/tutoring/${sessionId}`),

  // Create tutoring session
  createTutoringSession: (schoolId, sessionData) =>
    apiClient.post(`${BASE_PATH}/${schoolId}/tutoring`, sessionData),

  // Update tutoring session
  updateTutoringSession: (schoolId, sessionId, sessionData) =>
    apiClient.patch(`${BASE_PATH}/${schoolId}/tutoring/${sessionId}`, sessionData),

  // Book a tutoring session
  bookTutoringSession: (schoolId, sessionId, message = null) =>
    apiClient.post(`${BASE_PATH}/${schoolId}/tutoring/${sessionId}/book`, { message }),

  // ═══════════════════════════════════════════════════════════════════════════════
  //                           SHARED TESTS
  // ═══════════════════════════════════════════════════════════════════════════════

  // List shared tests
  listSharedTests: (schoolId, page = 1, filters = {}) => {
    const params = { page, ...filters };
    return apiClient.get(`${BASE_PATH}/${schoolId}/tests`, { params });
  },

  // Get shared test details
  getSharedTest: (schoolId, testId) =>
    apiClient.get(`${BASE_PATH}/${schoolId}/tests/${testId}`),

  // Create shared test
  createSharedTest: (schoolId, testData, fileUrl, solutionUrl = null) =>
    apiClient.post(`${BASE_PATH}/${schoolId}/tests`, {
      ...testData,
      file_url: fileUrl,
      solution_url: solutionUrl,
    }),

  // Delete shared test
  deleteSharedTest: (schoolId, testId) =>
    apiClient.delete(`${BASE_PATH}/${schoolId}/tests/${testId}`),
};

export default schoolsAPI;
