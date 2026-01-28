// src/pages/SchoolDetail.jsx
import React, { useState, useEffect } from 'react';
import { useParams, useNavigate, Link } from 'react-router-dom';
import { useSchool } from '../context/SchoolContext';
import { schoolsAPI } from '../api/schools';

const SchoolDetail = () => {
  const { schoolId } = useParams();
  const navigate = useNavigate();
  const { currentSchool, fetchSchool, joinSchool, leaveSchool, loading, error } = useSchool();

  const [activeTab, setActiveTab] = useState('forum');
  const [stats, setStats] = useState(null);
  const [membership, setMembership] = useState(null);
  const [categories, setCategories] = useState([]);
  const [notes, setNotes] = useState([]);
  const [tutoringSessions, setTutoringSessions] = useState([]);
  const [sharedTests, setSharedTests] = useState([]);
  const [joinLoading, setJoinLoading] = useState(false);

  useEffect(() => {
    if (schoolId) {
      fetchSchool(schoolId);
      fetchCategories();
      fetchStats();
    }
  }, [schoolId, fetchSchool]);

  useEffect(() => {
    // Fetch tab-specific data when tab changes
    if (activeTab === 'notes') fetchNotes();
    if (activeTab === 'tutoring') fetchTutoringSessions();
    if (activeTab === 'tests') fetchSharedTests();
  }, [activeTab, schoolId]);

  const fetchCategories = async () => {
    try {
      const response = await schoolsAPI.listCategories(schoolId);
      setCategories(response.data);
    } catch (err) {
      console.error('Error fetching categories:', err);
    }
  };

  const fetchStats = async () => {
    try {
      const response = await schoolsAPI.getSchoolStats(schoolId);
      setStats(response.data);
    } catch (err) {
      // User might not be a member yet
      console.error('Error fetching stats:', err);
    }
  };

  const fetchNotes = async () => {
    try {
      const response = await schoolsAPI.listNotes(schoolId);
      setNotes(response.data.items);
    } catch (err) {
      console.error('Error fetching notes:', err);
    }
  };

  const fetchTutoringSessions = async () => {
    try {
      const response = await schoolsAPI.listTutoringSessions(schoolId);
      setTutoringSessions(response.data.items);
    } catch (err) {
      console.error('Error fetching tutoring sessions:', err);
    }
  };

  const fetchSharedTests = async () => {
    try {
      const response = await schoolsAPI.listSharedTests(schoolId);
      setSharedTests(response.data.items);
    } catch (err) {
      console.error('Error fetching shared tests:', err);
    }
  };

  const handleJoin = async () => {
    setJoinLoading(true);
    try {
      const result = await joinSchool(schoolId);
      setMembership(result);
      alert(result.status === 'approved' ? 'You have joined the school!' : 'Your membership request has been submitted.');
    } catch (err) {
      alert(err.response?.data?.detail || 'Failed to join school');
    } finally {
      setJoinLoading(false);
    }
  };

  const handleLeave = async () => {
    if (!confirm('Are you sure you want to leave this school?')) return;
    try {
      await leaveSchool(schoolId);
      setMembership(null);
      navigate('/schools');
    } catch (err) {
      alert(err.response?.data?.detail || 'Failed to leave school');
    }
  };

  if (loading && !currentSchool) {
    return (
      <div className="flex justify-center items-center min-h-screen">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-indigo-600"></div>
      </div>
    );
  }

  if (!currentSchool) {
    return (
      <div className="max-w-4xl mx-auto p-6 text-center">
        <h2 className="text-xl font-semibold text-gray-900">School not found</h2>
        <Link to="/schools" className="text-indigo-600 hover:underline mt-2 inline-block">
          Back to schools
        </Link>
      </div>
    );
  }

  const tabs = [
    { id: 'forum', label: 'Forum', icon: 'M8 12h.01M12 12h.01M16 12h.01M21 12c0 4.418-4.03 8-9 8a9.863 9.863 0 01-4.255-.949L3 20l1.395-3.72C3.512 15.042 3 13.574 3 12c0-4.418 4.03-8 9-8s9 3.582 9 8z' },
    { id: 'notes', label: 'Notes', icon: 'M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z' },
    { id: 'tutoring', label: 'Tutoring', icon: 'M12 4.354a4 4 0 110 5.292M15 21H3v-1a6 6 0 0112 0v1zm0 0h6v-1a6 6 0 00-9-5.197M13 7a4 4 0 11-8 0 4 4 0 018 0z' },
    { id: 'tests', label: 'Tests', icon: 'M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2m-3 7h3m-3 4h3m-6-4h.01M9 16h.01' },
    { id: 'members', label: 'Members', icon: 'M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2c0-.656-.126-1.283-.356-1.857M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2c0-.656.126-1.283.356-1.857m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0zm6 3a2 2 0 11-4 0 2 2 0 014 0zM7 10a2 2 0 11-4 0 2 2 0 014 0z' },
  ];

  return (
    <div className="max-w-6xl mx-auto p-6">
      {/* Header */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-200 p-6 mb-6">
        <div className="flex items-start gap-6">
          {currentSchool.logo_url ? (
            <img
              src={currentSchool.logo_url}
              alt={currentSchool.name}
              className="w-24 h-24 rounded-xl object-cover"
            />
          ) : (
            <div className="w-24 h-24 bg-indigo-100 rounded-xl flex items-center justify-center">
              <svg className="w-12 h-12 text-indigo-600" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 21V5a2 2 0 00-2-2H7a2 2 0 00-2 2v16m14 0h2m-2 0h-5m-9 0H3m2 0h5M9 7h1m-1 4h1m4-4h1m-1 4h1m-5 10v-5a1 1 0 011-1h2a1 1 0 011 1v5m-4 0h4" />
              </svg>
            </div>
          )}

          <div className="flex-1">
            <div className="flex items-center gap-3">
              <h1 className="text-2xl font-bold text-gray-900">{currentSchool.name}</h1>
              {currentSchool.is_verified && (
                <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800">
                  Verified
                </span>
              )}
            </div>

            {currentSchool.description && (
              <p className="text-gray-600 mt-2">{currentSchool.description}</p>
            )}

            <div className="flex items-center gap-4 mt-4 text-sm text-gray-500">
              {currentSchool.address && (
                <span className="flex items-center gap-1">
                  <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M17.657 16.657L13.414 20.9a1.998 1.998 0 01-2.827 0l-4.244-4.243a8 8 0 1111.314 0z" />
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 11a3 3 0 11-6 0 3 3 0 016 0z" />
                  </svg>
                  {currentSchool.address}
                </span>
              )}
              {currentSchool.website && (
                <a
                  href={currentSchool.website}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex items-center gap-1 text-indigo-600 hover:underline"
                >
                  <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9" />
                  </svg>
                  Website
                </a>
              )}
              <span className="flex items-center gap-1">
                <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2c0-.656-.126-1.283-.356-1.857M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2c0-.656.126-1.283.356-1.857m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0zm6 3a2 2 0 11-4 0 2 2 0 014 0zM7 10a2 2 0 11-4 0 2 2 0 014 0z" />
                </svg>
                {currentSchool.member_count || 0} members
              </span>
            </div>
          </div>

          <div>
            <button
              onClick={handleJoin}
              disabled={joinLoading}
              className="bg-indigo-600 text-white px-6 py-2 rounded-lg hover:bg-indigo-700 disabled:opacity-50"
            >
              {joinLoading ? 'Joining...' : 'Join School'}
            </button>
          </div>
        </div>

        {/* Stats */}
        {stats && (
          <div className="grid grid-cols-4 gap-4 mt-6 pt-6 border-t border-gray-200">
            <div className="text-center">
              <div className="text-2xl font-bold text-gray-900">{stats.member_count}</div>
              <div className="text-sm text-gray-500">Members</div>
            </div>
            <div className="text-center">
              <div className="text-2xl font-bold text-gray-900">{stats.note_count}</div>
              <div className="text-sm text-gray-500">Notes</div>
            </div>
            <div className="text-center">
              <div className="text-2xl font-bold text-gray-900">{stats.open_tutoring_sessions}</div>
              <div className="text-sm text-gray-500">Tutoring</div>
            </div>
            <div className="text-center">
              <div className="text-2xl font-bold text-gray-900">{stats.shared_tests}</div>
              <div className="text-sm text-gray-500">Tests</div>
            </div>
          </div>
        )}
      </div>

      {/* Tabs */}
      <div className="bg-white rounded-xl shadow-sm border border-gray-200">
        <div className="border-b border-gray-200">
          <nav className="flex -mb-px">
            {tabs.map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`flex items-center gap-2 px-6 py-4 text-sm font-medium border-b-2 ${
                  activeTab === tab.id
                    ? 'border-indigo-600 text-indigo-600'
                    : 'border-transparent text-gray-500 hover:text-gray-700 hover:border-gray-300'
                }`}
              >
                <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d={tab.icon} />
                </svg>
                {tab.label}
              </button>
            ))}
          </nav>
        </div>

        <div className="p-6">
          {/* Forum Tab */}
          {activeTab === 'forum' && (
            <ForumTab schoolId={schoolId} categories={categories} />
          )}

          {/* Notes Tab */}
          {activeTab === 'notes' && (
            <NotesTab schoolId={schoolId} notes={notes} onRefresh={fetchNotes} />
          )}

          {/* Tutoring Tab */}
          {activeTab === 'tutoring' && (
            <TutoringTab schoolId={schoolId} sessions={tutoringSessions} onRefresh={fetchTutoringSessions} />
          )}

          {/* Tests Tab */}
          {activeTab === 'tests' && (
            <TestsTab schoolId={schoolId} tests={sharedTests} onRefresh={fetchSharedTests} />
          )}

          {/* Members Tab */}
          {activeTab === 'members' && (
            <MembersTab schoolId={schoolId} />
          )}
        </div>
      </div>
    </div>
  );
};

// Forum Tab Component
const ForumTab = ({ schoolId, categories }) => {
  return (
    <div>
      <div className="flex justify-between items-center mb-6">
        <h3 className="text-lg font-semibold">School Forum</h3>
        <Link
          to={`/forum/create-topic?school_id=${schoolId}`}
          className="bg-indigo-600 text-white px-4 py-2 rounded-lg hover:bg-indigo-700"
        >
          New Topic
        </Link>
      </div>

      {/* Categories */}
      {categories.length > 0 && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
          {categories.map((category) => (
            <Link
              key={category.id}
              to={`/forum?school_id=${schoolId}&category_id=${category.id}`}
              className="p-4 rounded-lg border border-gray-200 hover:border-indigo-300 hover:shadow-sm transition-all"
              style={{ borderLeftColor: category.color, borderLeftWidth: '4px' }}
            >
              <h4 className="font-medium text-gray-900">{category.name}</h4>
              {category.description && (
                <p className="text-sm text-gray-500 mt-1 line-clamp-2">{category.description}</p>
              )}
            </Link>
          ))}
        </div>
      )}

      <div className="text-center text-gray-500 py-8">
        <Link to={`/forum?school_id=${schoolId}`} className="text-indigo-600 hover:underline">
          View all topics in this school's forum
        </Link>
      </div>
    </div>
  );
};

// Notes Tab Component
const NotesTab = ({ schoolId, notes, onRefresh }) => {
  const [showCreate, setShowCreate] = useState(false);

  return (
    <div>
      <div className="flex justify-between items-center mb-6">
        <h3 className="text-lg font-semibold">Shared Notes</h3>
        <button
          onClick={() => setShowCreate(true)}
          className="bg-indigo-600 text-white px-4 py-2 rounded-lg hover:bg-indigo-700"
        >
          Share Note
        </button>
      </div>

      {notes.length === 0 ? (
        <div className="text-center py-12 text-gray-500">
          No notes shared yet. Be the first to share!
        </div>
      ) : (
        <div className="space-y-4">
          {notes.map((note) => (
            <div key={note.id} className="p-4 border border-gray-200 rounded-lg hover:shadow-sm">
              <div className="flex justify-between items-start">
                <div>
                  <h4 className="font-medium text-gray-900">{note.title}</h4>
                  <span className="inline-block px-2 py-0.5 bg-gray-100 text-gray-600 text-xs rounded mt-1">
                    {note.subject}
                  </span>
                </div>
                <span className="text-sm text-gray-500">{note.download_count} downloads</span>
              </div>
              {note.description && (
                <p className="text-sm text-gray-600 mt-2">{note.description}</p>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

// Tutoring Tab Component
const TutoringTab = ({ schoolId, sessions, onRefresh }) => {
  return (
    <div>
      <div className="flex justify-between items-center mb-6">
        <h3 className="text-lg font-semibold">Tutoring Sessions</h3>
        <button className="bg-indigo-600 text-white px-4 py-2 rounded-lg hover:bg-indigo-700">
          Offer Tutoring
        </button>
      </div>

      {sessions.length === 0 ? (
        <div className="text-center py-12 text-gray-500">
          No tutoring sessions available. Offer to help your classmates!
        </div>
      ) : (
        <div className="space-y-4">
          {sessions.map((session) => (
            <div key={session.id} className="p-4 border border-gray-200 rounded-lg hover:shadow-sm">
              <div className="flex justify-between items-start">
                <div>
                  <span className={`inline-block px-2 py-0.5 text-xs rounded ${
                    session.session_type === 'offer' ? 'bg-green-100 text-green-800' : 'bg-yellow-100 text-yellow-800'
                  }`}>
                    {session.session_type === 'offer' ? 'Offering' : 'Seeking'}
                  </span>
                  <h4 className="font-medium text-gray-900 mt-1">{session.title}</h4>
                  <span className="text-sm text-gray-500">{session.subject}</span>
                </div>
                <span className={`px-2 py-1 text-xs rounded ${
                  session.status === 'open' ? 'bg-green-100 text-green-800' : 'bg-gray-100 text-gray-600'
                }`}>
                  {session.status}
                </span>
              </div>
              {session.description && (
                <p className="text-sm text-gray-600 mt-2">{session.description}</p>
              )}
              {session.scheduled_at && (
                <p className="text-sm text-gray-500 mt-2">
                  Scheduled: {new Date(session.scheduled_at).toLocaleString()}
                </p>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

// Tests Tab Component
const TestsTab = ({ schoolId, tests, onRefresh }) => {
  return (
    <div>
      <div className="flex justify-between items-center mb-6">
        <h3 className="text-lg font-semibold">Shared Tests & Exams</h3>
        <button className="bg-indigo-600 text-white px-4 py-2 rounded-lg hover:bg-indigo-700">
          Share Test
        </button>
      </div>

      {tests.length === 0 ? (
        <div className="text-center py-12 text-gray-500">
          No tests shared yet. Help your classmates prepare!
        </div>
      ) : (
        <div className="space-y-4">
          {tests.map((test) => (
            <div key={test.id} className="p-4 border border-gray-200 rounded-lg hover:shadow-sm">
              <div className="flex justify-between items-start">
                <div>
                  <h4 className="font-medium text-gray-900">{test.title}</h4>
                  <div className="flex items-center gap-2 mt-1">
                    <span className="text-sm text-gray-500">{test.subject}</span>
                    <span className="px-2 py-0.5 bg-gray-100 text-gray-600 text-xs rounded">
                      {test.test_type}
                    </span>
                    {test.has_solutions && (
                      <span className="px-2 py-0.5 bg-green-100 text-green-800 text-xs rounded">
                        Solutions included
                      </span>
                    )}
                  </div>
                </div>
                <span className="text-sm text-gray-500">{test.download_count} downloads</span>
              </div>
              {test.professor_name && (
                <p className="text-sm text-gray-500 mt-2">Professor: {test.professor_name}</p>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

// Members Tab Component
const MembersTab = ({ schoolId }) => {
  const [members, setMembers] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchMembers = async () => {
      try {
        const response = await schoolsAPI.listMembers(schoolId, 'approved');
        setMembers(response.data);
      } catch (err) {
        console.error('Error fetching members:', err);
      } finally {
        setLoading(false);
      }
    };
    fetchMembers();
  }, [schoolId]);

  if (loading) {
    return <div className="text-center py-8">Loading members...</div>;
  }

  return (
    <div>
      <h3 className="text-lg font-semibold mb-6">School Members ({members.length})</h3>
      <div className="space-y-3">
        {members.map((member) => (
          <div key={member.id} className="flex items-center justify-between p-3 border border-gray-200 rounded-lg">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 bg-gray-200 rounded-full flex items-center justify-center">
                <svg className="w-5 h-5 text-gray-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z" />
                </svg>
              </div>
              <div>
                <span className="text-gray-900">Member</span>
                <span className={`ml-2 px-2 py-0.5 text-xs rounded ${
                  member.role === 'admin' ? 'bg-purple-100 text-purple-800' :
                  member.role === 'moderator' ? 'bg-blue-100 text-blue-800' :
                  'bg-gray-100 text-gray-600'
                }`}>
                  {member.role}
                </span>
              </div>
            </div>
            <span className="text-sm text-gray-500">
              Joined {new Date(member.joined_at).toLocaleDateString()}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
};

export default SchoolDetail;
