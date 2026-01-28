# app/schools/schemas.py
"""
Pydantic schemas for Schools, Notes, Tutoring Sessions, and Shared Tests.
"""
from datetime import datetime
from uuid import UUID
from typing import List, Optional
from pydantic import BaseModel, Field, field_validator, ConfigDict


# ─────────────────────────  SCHOOL SCHEMAS  ──────────────────────────

class SchoolCreate(BaseModel):
    """Schema for creating a new school"""
    name: str = Field(..., min_length=3, max_length=200, description="School name")
    description: Optional[str] = Field(None, max_length=2000, description="School description")
    address: Optional[str] = Field(None, max_length=500, description="Physical address")
    website: Optional[str] = Field(None, max_length=255, description="School website URL")

    @field_validator('name')
    @classmethod
    def validate_name(cls, v):
        if len(v.strip()) < 3:
            raise ValueError('School name must be at least 3 characters')
        return v.strip()


class SchoolUpdate(BaseModel):
    """Schema for updating a school"""
    name: Optional[str] = Field(None, min_length=3, max_length=200)
    description: Optional[str] = Field(None, max_length=2000)
    address: Optional[str] = Field(None, max_length=500)
    website: Optional[str] = Field(None, max_length=255)
    logo_url: Optional[str] = Field(None, max_length=500)


class SchoolRead(BaseModel):
    """Schema for reading school data"""
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: Optional[str] = None
    address: Optional[str] = None
    website: Optional[str] = None
    logo_url: Optional[str] = None
    is_verified: bool
    created_by: Optional[UUID] = None
    created_at: datetime
    member_count: Optional[int] = None


class SchoolList(BaseModel):
    """Paginated list of schools"""
    items: List[SchoolRead]
    total: int
    page: int
    page_size: int
    total_pages: int


# ─────────────────────────  MEMBERSHIP SCHEMAS  ──────────────────────────

class MembershipRequest(BaseModel):
    """Schema for requesting school membership"""
    school_id: int = Field(..., description="ID of the school to join")


class MembershipUpdate(BaseModel):
    """Schema for updating membership (by admins)"""
    status: str = Field(..., pattern="^(approved|rejected)$", description="New status")
    role: Optional[str] = Field(None, pattern="^(admin|moderator|member)$", description="New role")


class MembershipRead(BaseModel):
    """Schema for reading membership data"""
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: UUID
    school_id: int
    role: str
    status: str
    joined_at: datetime
    approved_at: Optional[datetime] = None


# ─────────────────────────  CATEGORY SCHEMAS  ──────────────────────────

class CategoryCreate(BaseModel):
    """Schema for creating a forum category"""
    name: str = Field(..., min_length=2, max_length=100, description="Category name")
    description: Optional[str] = Field(None, max_length=500, description="Category description")
    color: Optional[str] = Field("#6366f1", pattern="^#[0-9A-Fa-f]{6}$", description="Hex color code")
    icon: Optional[str] = Field(None, max_length=50, description="Icon name")
    display_order: Optional[int] = Field(0, ge=0, description="Display order")


class CategoryUpdate(BaseModel):
    """Schema for updating a category"""
    name: Optional[str] = Field(None, min_length=2, max_length=100)
    description: Optional[str] = Field(None, max_length=500)
    color: Optional[str] = Field(None, pattern="^#[0-9A-Fa-f]{6}$")
    icon: Optional[str] = Field(None, max_length=50)
    display_order: Optional[int] = Field(None, ge=0)
    is_active: Optional[bool] = None


class CategoryRead(BaseModel):
    """Schema for reading category data"""
    model_config = ConfigDict(from_attributes=True)

    id: int
    school_id: int
    name: str
    description: Optional[str] = None
    color: Optional[str] = None
    icon: Optional[str] = None
    display_order: int
    is_active: bool
    created_at: datetime


# ─────────────────────────  NOTE SCHEMAS  ──────────────────────────

class NoteCreate(BaseModel):
    """Schema for creating a note"""
    title: str = Field(..., min_length=5, max_length=200, description="Note title")
    description: Optional[str] = Field(None, max_length=1000, description="Note description")
    content: Optional[str] = Field(None, description="Note content (markdown)")
    subject: str = Field(..., min_length=2, max_length=100, description="Subject name")
    is_public: bool = Field(True, description="Whether note is visible to all members")

    @field_validator('title', 'subject')
    @classmethod
    def validate_not_empty(cls, v):
        if len(v.strip()) < 2:
            raise ValueError('Field must be at least 2 characters')
        return v.strip()


class NoteUpdate(BaseModel):
    """Schema for updating a note"""
    title: Optional[str] = Field(None, min_length=5, max_length=200)
    description: Optional[str] = Field(None, max_length=1000)
    content: Optional[str] = None
    subject: Optional[str] = Field(None, min_length=2, max_length=100)
    is_public: Optional[bool] = None


class NoteRead(BaseModel):
    """Schema for reading note data"""
    model_config = ConfigDict(from_attributes=True)

    id: int
    school_id: int
    author_id: UUID
    title: str
    description: Optional[str] = None
    content: Optional[str] = None
    subject: str
    file_url: Optional[str] = None
    file_type: Optional[str] = None
    download_count: int
    is_public: bool
    created_at: datetime
    updated_at: datetime


class NoteList(BaseModel):
    """Paginated list of notes"""
    items: List[NoteRead]
    total: int
    page: int
    page_size: int
    total_pages: int


# ─────────────────────────  TUTORING SESSION SCHEMAS  ──────────────────────────

class TutoringSessionCreate(BaseModel):
    """Schema for creating a tutoring session"""
    subject: str = Field(..., min_length=2, max_length=100, description="Subject")
    title: str = Field(..., min_length=5, max_length=200, description="Session title")
    description: Optional[str] = Field(None, max_length=2000, description="Session description")
    session_type: str = Field("offer", pattern="^(offer|request)$", description="Type of session")
    scheduled_at: Optional[datetime] = Field(None, description="Scheduled time")
    duration_minutes: int = Field(60, ge=15, le=480, description="Duration in minutes")
    location: Optional[str] = Field(None, max_length=200, description="Location or link")
    max_students: int = Field(1, ge=1, le=20, description="Max students for group sessions")
    is_free: bool = Field(True, description="Whether session is free")


class TutoringSessionUpdate(BaseModel):
    """Schema for updating a tutoring session"""
    title: Optional[str] = Field(None, min_length=5, max_length=200)
    description: Optional[str] = Field(None, max_length=2000)
    scheduled_at: Optional[datetime] = None
    duration_minutes: Optional[int] = Field(None, ge=15, le=480)
    location: Optional[str] = Field(None, max_length=200)
    max_students: Optional[int] = Field(None, ge=1, le=20)
    status: Optional[str] = Field(None, pattern="^(open|booked|completed|cancelled)$")


class TutoringSessionRead(BaseModel):
    """Schema for reading tutoring session data"""
    model_config = ConfigDict(from_attributes=True)

    id: int
    school_id: int
    tutor_id: UUID
    student_id: Optional[UUID] = None
    subject: str
    title: str
    description: Optional[str] = None
    session_type: str
    scheduled_at: Optional[datetime] = None
    duration_minutes: int
    location: Optional[str] = None
    max_students: int
    status: str
    is_free: bool
    created_at: datetime
    updated_at: datetime


class TutoringSessionList(BaseModel):
    """Paginated list of tutoring sessions"""
    items: List[TutoringSessionRead]
    total: int
    page: int
    page_size: int
    total_pages: int


class TutoringBooking(BaseModel):
    """Schema for booking a tutoring session"""
    message: Optional[str] = Field(None, max_length=500, description="Optional message to tutor")


# ─────────────────────────  SHARED TEST SCHEMAS  ──────────────────────────

class SharedTestCreate(BaseModel):
    """Schema for creating a shared test"""
    title: str = Field(..., min_length=5, max_length=200, description="Test title")
    subject: str = Field(..., min_length=2, max_length=100, description="Subject name")
    description: Optional[str] = Field(None, max_length=2000, description="Test description")
    professor_name: Optional[str] = Field(None, max_length=100, description="Professor name")
    test_date: Optional[datetime] = Field(None, description="When test was given")
    test_type: str = Field(
        "exam",
        pattern="^(quiz|midterm|final|exam|homework)$",
        description="Type of test"
    )
    has_solutions: bool = Field(False, description="Whether solutions are included")
    difficulty_rating: Optional[int] = Field(None, ge=1, le=5, description="Difficulty 1-5")


class SharedTestUpdate(BaseModel):
    """Schema for updating a shared test"""
    title: Optional[str] = Field(None, min_length=5, max_length=200)
    description: Optional[str] = Field(None, max_length=2000)
    professor_name: Optional[str] = Field(None, max_length=100)
    test_date: Optional[datetime] = None
    test_type: Optional[str] = Field(None, pattern="^(quiz|midterm|final|exam|homework)$")
    has_solutions: Optional[bool] = None
    difficulty_rating: Optional[int] = Field(None, ge=1, le=5)


class SharedTestRead(BaseModel):
    """Schema for reading shared test data"""
    model_config = ConfigDict(from_attributes=True)

    id: int
    school_id: int
    author_id: UUID
    title: str
    subject: str
    description: Optional[str] = None
    professor_name: Optional[str] = None
    test_date: Optional[datetime] = None
    test_type: str
    file_url: str
    file_type: Optional[str] = None
    solution_url: Optional[str] = None
    has_solutions: bool
    difficulty_rating: Optional[int] = None
    download_count: int
    is_verified: bool
    created_at: datetime
    updated_at: datetime


class SharedTestList(BaseModel):
    """Paginated list of shared tests"""
    items: List[SharedTestRead]
    total: int
    page: int
    page_size: int
    total_pages: int
