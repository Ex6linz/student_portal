# app/schools/models.py
"""
Models for Schools, Notes, Tutoring Sessions, and Shared Tests.
These models enable school-specific forums and student collaboration features.
"""
from datetime import datetime, timezone
from uuid import UUID, uuid4
from typing import Optional, List, Literal

from sqlmodel import SQLModel, Field, Relationship
import sqlalchemy as sa
from sqlalchemy import func, UniqueConstraint, Index
from sqlalchemy.dialects.postgresql import UUID as PG_UUID


class School(SQLModel, table=True):
    """
    Represents a school/institution where students can join and collaborate.
    Schools have their own forums, notes, and tutoring sessions.
    """
    __tablename__ = "schools"

    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(
        sa_column=sa.Column(sa.String(200), nullable=False, index=True),
        description="Name of the school"
    )
    description: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.Text, nullable=True),
        description="Description of the school"
    )
    address: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.String(500), nullable=True),
        description="Physical address of the school"
    )
    website: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.String(255), nullable=True),
        description="School website URL"
    )
    logo_url: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.String(500), nullable=True),
        description="URL to school logo"
    )
    is_verified: bool = Field(
        default=False,
        sa_column=sa.Column(sa.Boolean, nullable=False, server_default="false"),
        description="Whether the school is verified by admins"
    )
    created_by: UUID = Field(
        sa_column=sa.Column(
            PG_UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True
        ),
        description="User who created this school"
    )
    created_at: datetime = Field(
        sa_column=sa.Column(
            sa.DateTime(timezone=True),
            server_default=func.now(),
            nullable=False
        )
    )
    updated_at: datetime = Field(
        sa_column=sa.Column(
            sa.DateTime(timezone=True),
            server_default=func.now(),
            onupdate=func.now(),
            nullable=False
        )
    )

    # Relationships
    members: List["SchoolMembership"] = Relationship(
        back_populates="school",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    categories: List["ForumCategory"] = Relationship(
        back_populates="school",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    notes: List["Note"] = Relationship(
        back_populates="school",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    tutoring_sessions: List["TutoringSession"] = Relationship(
        back_populates="school",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )
    shared_tests: List["SharedTest"] = Relationship(
        back_populates="school",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"}
    )


class SchoolMembership(SQLModel, table=True):
    """
    Many-to-many relationship between users and schools.
    Tracks membership status and roles within schools.
    """
    __tablename__ = "school_memberships"

    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: UUID = Field(
        sa_column=sa.Column(
            PG_UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
            index=True
        )
    )
    school_id: int = Field(
        foreign_key="schools.id",
        description="ID of the school"
    )
    role: str = Field(
        default="member",
        sa_column=sa.Column(
            sa.String(20),
            nullable=False,
            server_default="member"
        ),
        description="Role within the school: admin, moderator, member"
    )
    status: str = Field(
        default="pending",
        sa_column=sa.Column(
            sa.String(20),
            nullable=False,
            server_default="pending"
        ),
        description="Membership status: pending, approved, rejected"
    )
    joined_at: datetime = Field(
        sa_column=sa.Column(
            sa.DateTime(timezone=True),
            server_default=func.now(),
            nullable=False
        )
    )
    approved_at: Optional[datetime] = Field(
        default=None,
        sa_column=sa.Column(sa.DateTime(timezone=True), nullable=True)
    )

    # Relationships
    school: Optional[School] = Relationship(back_populates="members")

    __table_args__ = (
        UniqueConstraint('user_id', 'school_id', name='uq_school_membership_user_school'),
        Index('ix_school_memberships_school_status', 'school_id', 'status'),
    )


class ForumCategory(SQLModel, table=True):
    """
    Categories for organizing forum topics within a school.
    Examples: General, Homework Help, Study Groups, Course-specific categories
    """
    __tablename__ = "forum_categories"

    id: Optional[int] = Field(default=None, primary_key=True)
    school_id: int = Field(
        foreign_key="schools.id",
        description="ID of the school this category belongs to"
    )
    name: str = Field(
        sa_column=sa.Column(sa.String(100), nullable=False),
        description="Category name"
    )
    description: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.Text, nullable=True),
        description="Category description"
    )
    color: Optional[str] = Field(
        default="#6366f1",
        sa_column=sa.Column(sa.String(7), nullable=True),
        description="Color code for the category (hex)"
    )
    icon: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.String(50), nullable=True),
        description="Icon name for the category"
    )
    display_order: int = Field(
        default=0,
        sa_column=sa.Column(sa.Integer, nullable=False, server_default="0"),
        description="Order in which category appears"
    )
    is_active: bool = Field(
        default=True,
        sa_column=sa.Column(sa.Boolean, nullable=False, server_default="true")
    )
    created_at: datetime = Field(
        sa_column=sa.Column(
            sa.DateTime(timezone=True),
            server_default=func.now(),
            nullable=False
        )
    )

    # Relationships
    school: Optional[School] = Relationship(back_populates="categories")

    __table_args__ = (
        UniqueConstraint('school_id', 'name', name='uq_forum_category_school_name'),
    )


class Note(SQLModel, table=True):
    """
    Shared study notes that students can upload and share with their school.
    Supports file attachments and categorization by subject/course.
    """
    __tablename__ = "notes"

    id: Optional[int] = Field(default=None, primary_key=True)
    school_id: int = Field(
        foreign_key="schools.id",
        description="ID of the school this note belongs to"
    )
    author_id: UUID = Field(
        sa_column=sa.Column(
            PG_UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
            index=True
        )
    )
    title: str = Field(
        sa_column=sa.Column(sa.String(200), nullable=False),
        description="Title of the notes"
    )
    description: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.Text, nullable=True),
        description="Description or summary of the notes"
    )
    content: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.Text, nullable=True),
        description="Main content of the notes (markdown supported)"
    )
    subject: str = Field(
        sa_column=sa.Column(sa.String(100), nullable=False, index=True),
        description="Subject/course name"
    )
    file_url: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.String(500), nullable=True),
        description="URL to attached file (PDF, images, etc.)"
    )
    file_type: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.String(50), nullable=True),
        description="MIME type of the attached file"
    )
    download_count: int = Field(
        default=0,
        sa_column=sa.Column(sa.Integer, nullable=False, server_default="0"),
        description="Number of times this note has been downloaded"
    )
    is_public: bool = Field(
        default=True,
        sa_column=sa.Column(sa.Boolean, nullable=False, server_default="true"),
        description="Whether this note is visible to all school members"
    )
    created_at: datetime = Field(
        sa_column=sa.Column(
            sa.DateTime(timezone=True),
            server_default=func.now(),
            nullable=False
        )
    )
    updated_at: datetime = Field(
        sa_column=sa.Column(
            sa.DateTime(timezone=True),
            server_default=func.now(),
            onupdate=func.now(),
            nullable=False
        )
    )

    # Relationships
    school: Optional[School] = Relationship(back_populates="notes")

    __table_args__ = (
        Index('ix_notes_school_subject', 'school_id', 'subject'),
    )


class TutoringSession(SQLModel, table=True):
    """
    Tutoring sessions that students can offer or request.
    Allows students to help each other with subjects they're good at.
    """
    __tablename__ = "tutoring_sessions"

    id: Optional[int] = Field(default=None, primary_key=True)
    school_id: int = Field(
        foreign_key="schools.id",
        description="ID of the school"
    )
    tutor_id: UUID = Field(
        sa_column=sa.Column(
            PG_UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
            index=True
        ),
        description="User offering tutoring"
    )
    student_id: Optional[UUID] = Field(
        default=None,
        sa_column=sa.Column(
            PG_UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True
        ),
        description="User receiving tutoring (null if open session)"
    )
    subject: str = Field(
        sa_column=sa.Column(sa.String(100), nullable=False, index=True),
        description="Subject being tutored"
    )
    title: str = Field(
        sa_column=sa.Column(sa.String(200), nullable=False),
        description="Title/description of the tutoring session"
    )
    description: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.Text, nullable=True),
        description="Detailed description of what will be covered"
    )
    session_type: str = Field(
        default="offer",
        sa_column=sa.Column(
            sa.String(20),
            nullable=False,
            server_default="offer"
        ),
        description="Type: 'offer' (tutor offering) or 'request' (student seeking)"
    )
    scheduled_at: Optional[datetime] = Field(
        default=None,
        sa_column=sa.Column(sa.DateTime(timezone=True), nullable=True),
        description="When the session is scheduled"
    )
    duration_minutes: int = Field(
        default=60,
        sa_column=sa.Column(sa.Integer, nullable=False, server_default="60"),
        description="Expected duration in minutes"
    )
    location: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.String(200), nullable=True),
        description="Location (room, online link, etc.)"
    )
    max_students: int = Field(
        default=1,
        sa_column=sa.Column(sa.Integer, nullable=False, server_default="1"),
        description="Maximum number of students (for group sessions)"
    )
    status: str = Field(
        default="open",
        sa_column=sa.Column(
            sa.String(20),
            nullable=False,
            server_default="open"
        ),
        description="Status: open, booked, completed, cancelled"
    )
    is_free: bool = Field(
        default=True,
        sa_column=sa.Column(sa.Boolean, nullable=False, server_default="true"),
        description="Whether the session is free"
    )
    created_at: datetime = Field(
        sa_column=sa.Column(
            sa.DateTime(timezone=True),
            server_default=func.now(),
            nullable=False
        )
    )
    updated_at: datetime = Field(
        sa_column=sa.Column(
            sa.DateTime(timezone=True),
            server_default=func.now(),
            onupdate=func.now(),
            nullable=False
        )
    )

    # Relationships
    school: Optional[School] = Relationship(back_populates="tutoring_sessions")

    __table_args__ = (
        Index('ix_tutoring_sessions_school_subject', 'school_id', 'subject'),
        Index('ix_tutoring_sessions_status', 'status'),
    )


class SharedTest(SQLModel, table=True):
    """
    Past tests/exams that students can share to help others prepare.
    Includes metadata about the test and optional solutions.
    """
    __tablename__ = "shared_tests"

    id: Optional[int] = Field(default=None, primary_key=True)
    school_id: int = Field(
        foreign_key="schools.id",
        description="ID of the school"
    )
    author_id: UUID = Field(
        sa_column=sa.Column(
            PG_UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
            index=True
        )
    )
    title: str = Field(
        sa_column=sa.Column(sa.String(200), nullable=False),
        description="Title of the test"
    )
    subject: str = Field(
        sa_column=sa.Column(sa.String(100), nullable=False, index=True),
        description="Subject/course name"
    )
    description: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.Text, nullable=True),
        description="Description or notes about the test"
    )
    professor_name: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.String(100), nullable=True),
        description="Name of the professor who gave the test"
    )
    test_date: Optional[datetime] = Field(
        default=None,
        sa_column=sa.Column(sa.DateTime(timezone=True), nullable=True),
        description="When the test was originally given"
    )
    test_type: str = Field(
        default="exam",
        sa_column=sa.Column(
            sa.String(20),
            nullable=False,
            server_default="exam"
        ),
        description="Type: quiz, midterm, final, exam, homework"
    )
    file_url: str = Field(
        sa_column=sa.Column(sa.String(500), nullable=False),
        description="URL to the test file"
    )
    file_type: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.String(50), nullable=True),
        description="MIME type of the file"
    )
    solution_url: Optional[str] = Field(
        default=None,
        sa_column=sa.Column(sa.String(500), nullable=True),
        description="URL to the solution file (if available)"
    )
    has_solutions: bool = Field(
        default=False,
        sa_column=sa.Column(sa.Boolean, nullable=False, server_default="false"),
        description="Whether solutions are included"
    )
    difficulty_rating: Optional[int] = Field(
        default=None,
        sa_column=sa.Column(sa.Integer, nullable=True),
        description="Difficulty rating 1-5"
    )
    download_count: int = Field(
        default=0,
        sa_column=sa.Column(sa.Integer, nullable=False, server_default="0"),
        description="Number of downloads"
    )
    is_verified: bool = Field(
        default=False,
        sa_column=sa.Column(sa.Boolean, nullable=False, server_default="false"),
        description="Whether the test has been verified by moderators"
    )
    created_at: datetime = Field(
        sa_column=sa.Column(
            sa.DateTime(timezone=True),
            server_default=func.now(),
            nullable=False
        )
    )
    updated_at: datetime = Field(
        sa_column=sa.Column(
            sa.DateTime(timezone=True),
            server_default=func.now(),
            onupdate=func.now(),
            nullable=False
        )
    )

    # Relationships
    school: Optional[School] = Relationship(back_populates="shared_tests")

    __table_args__ = (
        Index('ix_shared_tests_school_subject', 'school_id', 'subject'),
    )
