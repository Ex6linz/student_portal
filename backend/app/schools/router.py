# app/schools/router.py
"""
API endpoints for Schools, Memberships, Notes, Tutoring Sessions, and Shared Tests.
"""
import logging
from typing import Optional
from uuid import UUID
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Path, Body, Query, status, Request, UploadFile, File
from sqlalchemy.orm import Session
from sqlalchemy import select, desc, asc, func, and_, or_

from app.core.database import get_session
from app.core.limiter import limiter
from app.auth.deps import get_current_user
from app.auth.models import User
from app.schools.models import (
    School, SchoolMembership, ForumCategory, Note, TutoringSession, SharedTest
)
from app.schools.schemas import (
    SchoolCreate, SchoolUpdate, SchoolRead, SchoolList,
    MembershipRequest, MembershipUpdate, MembershipRead,
    CategoryCreate, CategoryUpdate, CategoryRead,
    NoteCreate, NoteUpdate, NoteRead, NoteList,
    TutoringSessionCreate, TutoringSessionUpdate, TutoringSessionRead, TutoringSessionList, TutoringBooking,
    SharedTestCreate, SharedTestUpdate, SharedTestRead, SharedTestList,
)

router = APIRouter(tags=["schools"])
logger = logging.getLogger(__name__)

PAGE_SIZE = 20


# ═══════════════════════════════════════════════════════════════════════════════
#                               HELPER FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════════════

def get_user_membership(db: Session, user_id: UUID, school_id: int) -> Optional[SchoolMembership]:
    """Get user's membership in a school"""
    return db.scalar(
        select(SchoolMembership).where(
            and_(
                SchoolMembership.user_id == user_id,
                SchoolMembership.school_id == school_id,
                SchoolMembership.status == "approved"
            )
        )
    )


def require_school_membership(db: Session, user_id: UUID, school_id: int) -> SchoolMembership:
    """Require user to be an approved member of the school"""
    membership = get_user_membership(db, user_id, school_id)
    if not membership:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You must be a member of this school to perform this action"
        )
    return membership


def require_school_admin(db: Session, user_id: UUID, school_id: int) -> SchoolMembership:
    """Require user to be an admin of the school"""
    membership = require_school_membership(db, user_id, school_id)
    if membership.role not in ("admin", "moderator"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You must be a school admin or moderator to perform this action"
        )
    return membership


# ═══════════════════════════════════════════════════════════════════════════════
#                               SCHOOL ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@router.get(
    "/",
    response_model=SchoolList,
    summary="List all schools",
    description="Get a paginated list of all schools. Can filter by search query.",
)
def list_schools(
    page: int = Query(1, ge=1, description="Page number"),
    search: Optional[str] = Query(None, description="Search by school name"),
    db: Session = Depends(get_session),
):
    """List all schools with optional search"""
    # Build query
    query = select(School)
    count_query = select(func.count(School.id))

    if search:
        search_filter = School.name.ilike(f"%{search}%")
        query = query.where(search_filter)
        count_query = count_query.where(search_filter)

    # Get total count
    total = db.scalar(count_query)
    total_pages = (total + PAGE_SIZE - 1) // PAGE_SIZE if total > 0 else 0

    # Get schools with member count
    schools = db.scalars(
        query.order_by(desc(School.created_at))
        .limit(PAGE_SIZE)
        .offset((page - 1) * PAGE_SIZE)
    ).all()

    # Add member counts
    school_list = []
    for school in schools:
        member_count = db.scalar(
            select(func.count(SchoolMembership.id)).where(
                and_(
                    SchoolMembership.school_id == school.id,
                    SchoolMembership.status == "approved"
                )
            )
        )
        school_data = SchoolRead.model_validate(school)
        school_data.member_count = member_count
        school_list.append(school_data)

    return SchoolList(
        items=school_list,
        total=total,
        page=page,
        page_size=PAGE_SIZE,
        total_pages=total_pages
    )


@router.post(
    "/",
    response_model=SchoolRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new school",
    description="Create a new school. The creator becomes the admin.",
)
@limiter.limit("5/hour")
def create_school(
    request: Request,
    payload: SchoolCreate = Body(...),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Create a new school"""
    # Check if school with same name exists
    existing = db.scalar(select(School).where(School.name == payload.name))
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A school with this name already exists"
        )

    # Create school
    school = School(
        name=payload.name,
        description=payload.description,
        address=payload.address,
        website=payload.website,
        created_by=current_user.id,
    )
    db.add(school)
    db.flush()

    # Add creator as admin
    membership = SchoolMembership(
        user_id=current_user.id,
        school_id=school.id,
        role="admin",
        status="approved",
        approved_at=datetime.now(timezone.utc),
    )
    db.add(membership)

    # Create default categories
    default_categories = [
        ("General Discussion", "General topics and announcements", "#6366f1", 0),
        ("Homework Help", "Get help with assignments", "#10b981", 1),
        ("Study Groups", "Form and find study groups", "#f59e0b", 2),
        ("Course Reviews", "Share course experiences", "#ef4444", 3),
    ]
    for name, desc, color, order in default_categories:
        category = ForumCategory(
            school_id=school.id,
            name=name,
            description=desc,
            color=color,
            display_order=order,
        )
        db.add(category)

    db.commit()
    db.refresh(school)

    result = SchoolRead.model_validate(school)
    result.member_count = 1
    return result


@router.get(
    "/{school_id}",
    response_model=SchoolRead,
    summary="Get school details",
    description="Get details of a specific school.",
)
def get_school(
    school_id: int = Path(..., ge=1, description="School ID"),
    db: Session = Depends(get_session),
):
    """Get school details"""
    school = db.get(School, school_id)
    if not school:
        raise HTTPException(status_code=404, detail="School not found")

    member_count = db.scalar(
        select(func.count(SchoolMembership.id)).where(
            and_(
                SchoolMembership.school_id == school_id,
                SchoolMembership.status == "approved"
            )
        )
    )

    result = SchoolRead.model_validate(school)
    result.member_count = member_count
    return result


@router.patch(
    "/{school_id}",
    response_model=SchoolRead,
    summary="Update school",
    description="Update school details. Only admins can update.",
)
def update_school(
    school_id: int = Path(..., ge=1),
    payload: SchoolUpdate = Body(...),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Update school details"""
    school = db.get(School, school_id)
    if not school:
        raise HTTPException(status_code=404, detail="School not found")

    require_school_admin(db, current_user.id, school_id)

    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(school, field, value)

    db.commit()
    db.refresh(school)
    return SchoolRead.model_validate(school)


# ═══════════════════════════════════════════════════════════════════════════════
#                           MEMBERSHIP ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@router.post(
    "/{school_id}/join",
    response_model=MembershipRead,
    status_code=status.HTTP_201_CREATED,
    summary="Request to join a school",
    description="Submit a request to join a school. Requires admin approval.",
)
def join_school(
    school_id: int = Path(..., ge=1),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Request to join a school"""
    school = db.get(School, school_id)
    if not school:
        raise HTTPException(status_code=404, detail="School not found")

    # Check existing membership
    existing = db.scalar(
        select(SchoolMembership).where(
            and_(
                SchoolMembership.user_id == current_user.id,
                SchoolMembership.school_id == school_id
            )
        )
    )
    if existing:
        if existing.status == "approved":
            raise HTTPException(status_code=400, detail="You are already a member of this school")
        elif existing.status == "pending":
            raise HTTPException(status_code=400, detail="Your membership request is pending")
        elif existing.status == "rejected":
            # Allow re-requesting after rejection
            existing.status = "pending"
            existing.joined_at = datetime.now(timezone.utc)
            db.commit()
            db.refresh(existing)
            return existing

    # Create membership request
    membership = SchoolMembership(
        user_id=current_user.id,
        school_id=school_id,
        role="member",
        status="pending",
    )
    db.add(membership)
    db.commit()
    db.refresh(membership)
    return membership


@router.get(
    "/{school_id}/members",
    response_model=list[MembershipRead],
    summary="List school members",
    description="Get list of school members. Only members can view.",
)
def list_members(
    school_id: int = Path(..., ge=1),
    status_filter: Optional[str] = Query(None, pattern="^(pending|approved|rejected)$"),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """List school members"""
    require_school_membership(db, current_user.id, school_id)

    query = select(SchoolMembership).where(SchoolMembership.school_id == school_id)
    if status_filter:
        query = query.where(SchoolMembership.status == status_filter)

    members = db.scalars(query.order_by(desc(SchoolMembership.joined_at))).all()
    return members


@router.patch(
    "/{school_id}/members/{user_id}",
    response_model=MembershipRead,
    summary="Update member status/role",
    description="Approve/reject membership or change role. Only admins can do this.",
)
def update_membership(
    school_id: int = Path(..., ge=1),
    user_id: UUID = Path(..., description="User ID to update"),
    payload: MembershipUpdate = Body(...),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Update membership status or role"""
    require_school_admin(db, current_user.id, school_id)

    membership = db.scalar(
        select(SchoolMembership).where(
            and_(
                SchoolMembership.school_id == school_id,
                SchoolMembership.user_id == user_id
            )
        )
    )
    if not membership:
        raise HTTPException(status_code=404, detail="Membership not found")

    if payload.status:
        membership.status = payload.status
        if payload.status == "approved":
            membership.approved_at = datetime.now(timezone.utc)

    if payload.role:
        membership.role = payload.role

    db.commit()
    db.refresh(membership)
    return membership


@router.delete(
    "/{school_id}/leave",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Leave a school",
    description="Leave a school. Admins cannot leave if they're the only admin.",
)
def leave_school(
    school_id: int = Path(..., ge=1),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Leave a school"""
    membership = db.scalar(
        select(SchoolMembership).where(
            and_(
                SchoolMembership.school_id == school_id,
                SchoolMembership.user_id == current_user.id
            )
        )
    )
    if not membership:
        raise HTTPException(status_code=404, detail="You are not a member of this school")

    # Check if user is the only admin
    if membership.role == "admin":
        admin_count = db.scalar(
            select(func.count(SchoolMembership.id)).where(
                and_(
                    SchoolMembership.school_id == school_id,
                    SchoolMembership.role == "admin",
                    SchoolMembership.status == "approved"
                )
            )
        )
        if admin_count <= 1:
            raise HTTPException(
                status_code=400,
                detail="You cannot leave as you are the only admin. Transfer admin role first."
            )

    db.delete(membership)
    db.commit()


# ═══════════════════════════════════════════════════════════════════════════════
#                           CATEGORY ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@router.get(
    "/{school_id}/categories",
    response_model=list[CategoryRead],
    summary="List forum categories",
    description="Get all forum categories for a school.",
)
def list_categories(
    school_id: int = Path(..., ge=1),
    db: Session = Depends(get_session),
):
    """List forum categories"""
    school = db.get(School, school_id)
    if not school:
        raise HTTPException(status_code=404, detail="School not found")

    categories = db.scalars(
        select(ForumCategory)
        .where(
            and_(
                ForumCategory.school_id == school_id,
                ForumCategory.is_active == True
            )
        )
        .order_by(ForumCategory.display_order)
    ).all()
    return categories


@router.post(
    "/{school_id}/categories",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create forum category",
    description="Create a new forum category. Only admins can create.",
)
def create_category(
    school_id: int = Path(..., ge=1),
    payload: CategoryCreate = Body(...),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Create a forum category"""
    require_school_admin(db, current_user.id, school_id)

    # Check for duplicate name
    existing = db.scalar(
        select(ForumCategory).where(
            and_(
                ForumCategory.school_id == school_id,
                ForumCategory.name == payload.name
            )
        )
    )
    if existing:
        raise HTTPException(status_code=400, detail="Category with this name already exists")

    category = ForumCategory(
        school_id=school_id,
        **payload.model_dump()
    )
    db.add(category)
    db.commit()
    db.refresh(category)
    return category


# ═══════════════════════════════════════════════════════════════════════════════
#                              NOTE ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@router.get(
    "/{school_id}/notes",
    response_model=NoteList,
    summary="List notes",
    description="Get notes shared in a school. Filter by subject.",
)
def list_notes(
    school_id: int = Path(..., ge=1),
    page: int = Query(1, ge=1),
    subject: Optional[str] = Query(None, description="Filter by subject"),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """List notes in a school"""
    require_school_membership(db, current_user.id, school_id)

    query = select(Note).where(Note.school_id == school_id)
    count_query = select(func.count(Note.id)).where(Note.school_id == school_id)

    if subject:
        query = query.where(Note.subject.ilike(f"%{subject}%"))
        count_query = count_query.where(Note.subject.ilike(f"%{subject}%"))

    total = db.scalar(count_query)
    total_pages = (total + PAGE_SIZE - 1) // PAGE_SIZE if total > 0 else 0

    notes = db.scalars(
        query.order_by(desc(Note.created_at))
        .limit(PAGE_SIZE)
        .offset((page - 1) * PAGE_SIZE)
    ).all()

    return NoteList(
        items=notes,
        total=total,
        page=page,
        page_size=PAGE_SIZE,
        total_pages=total_pages
    )


@router.post(
    "/{school_id}/notes",
    response_model=NoteRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create note",
    description="Share a new note with the school.",
)
@limiter.limit("20/hour")
def create_note(
    request: Request,
    school_id: int = Path(..., ge=1),
    payload: NoteCreate = Body(...),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Create a new note"""
    require_school_membership(db, current_user.id, school_id)

    note = Note(
        school_id=school_id,
        author_id=current_user.id,
        **payload.model_dump()
    )
    db.add(note)
    db.commit()
    db.refresh(note)
    return note


@router.get(
    "/{school_id}/notes/{note_id}",
    response_model=NoteRead,
    summary="Get note details",
)
def get_note(
    school_id: int = Path(..., ge=1),
    note_id: int = Path(..., ge=1),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Get note details"""
    require_school_membership(db, current_user.id, school_id)

    note = db.scalar(
        select(Note).where(
            and_(Note.id == note_id, Note.school_id == school_id)
        )
    )
    if not note:
        raise HTTPException(status_code=404, detail="Note not found")
    return note


@router.patch(
    "/{school_id}/notes/{note_id}",
    response_model=NoteRead,
    summary="Update note",
)
def update_note(
    school_id: int = Path(..., ge=1),
    note_id: int = Path(..., ge=1),
    payload: NoteUpdate = Body(...),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Update a note (only author can update)"""
    note = db.scalar(
        select(Note).where(
            and_(Note.id == note_id, Note.school_id == school_id)
        )
    )
    if not note:
        raise HTTPException(status_code=404, detail="Note not found")

    if note.author_id != current_user.id:
        raise HTTPException(status_code=403, detail="You can only edit your own notes")

    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(note, field, value)

    db.commit()
    db.refresh(note)
    return note


@router.delete(
    "/{school_id}/notes/{note_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete note",
)
def delete_note(
    school_id: int = Path(..., ge=1),
    note_id: int = Path(..., ge=1),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Delete a note"""
    note = db.scalar(
        select(Note).where(
            and_(Note.id == note_id, Note.school_id == school_id)
        )
    )
    if not note:
        raise HTTPException(status_code=404, detail="Note not found")

    # Allow author or admin to delete
    if note.author_id != current_user.id:
        membership = get_user_membership(db, current_user.id, school_id)
        if not membership or membership.role not in ("admin", "moderator"):
            raise HTTPException(status_code=403, detail="You can only delete your own notes")

    db.delete(note)
    db.commit()


# ═══════════════════════════════════════════════════════════════════════════════
#                         TUTORING SESSION ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@router.get(
    "/{school_id}/tutoring",
    response_model=TutoringSessionList,
    summary="List tutoring sessions",
    description="Get tutoring sessions. Filter by subject, type, or status.",
)
def list_tutoring_sessions(
    school_id: int = Path(..., ge=1),
    page: int = Query(1, ge=1),
    subject: Optional[str] = Query(None, description="Filter by subject"),
    session_type: Optional[str] = Query(None, pattern="^(offer|request)$"),
    status_filter: Optional[str] = Query(None, alias="status", pattern="^(open|booked|completed|cancelled)$"),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """List tutoring sessions"""
    require_school_membership(db, current_user.id, school_id)

    query = select(TutoringSession).where(TutoringSession.school_id == school_id)
    count_query = select(func.count(TutoringSession.id)).where(TutoringSession.school_id == school_id)

    if subject:
        query = query.where(TutoringSession.subject.ilike(f"%{subject}%"))
        count_query = count_query.where(TutoringSession.subject.ilike(f"%{subject}%"))

    if session_type:
        query = query.where(TutoringSession.session_type == session_type)
        count_query = count_query.where(TutoringSession.session_type == session_type)

    if status_filter:
        query = query.where(TutoringSession.status == status_filter)
        count_query = count_query.where(TutoringSession.status == status_filter)

    total = db.scalar(count_query)
    total_pages = (total + PAGE_SIZE - 1) // PAGE_SIZE if total > 0 else 0

    sessions = db.scalars(
        query.order_by(desc(TutoringSession.created_at))
        .limit(PAGE_SIZE)
        .offset((page - 1) * PAGE_SIZE)
    ).all()

    return TutoringSessionList(
        items=sessions,
        total=total,
        page=page,
        page_size=PAGE_SIZE,
        total_pages=total_pages
    )


@router.post(
    "/{school_id}/tutoring",
    response_model=TutoringSessionRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create tutoring session",
    description="Offer or request tutoring help.",
)
@limiter.limit("10/hour")
def create_tutoring_session(
    request: Request,
    school_id: int = Path(..., ge=1),
    payload: TutoringSessionCreate = Body(...),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Create a tutoring session"""
    require_school_membership(db, current_user.id, school_id)

    session = TutoringSession(
        school_id=school_id,
        tutor_id=current_user.id,
        **payload.model_dump()
    )
    db.add(session)
    db.commit()
    db.refresh(session)
    return session


@router.get(
    "/{school_id}/tutoring/{session_id}",
    response_model=TutoringSessionRead,
    summary="Get tutoring session details",
)
def get_tutoring_session(
    school_id: int = Path(..., ge=1),
    session_id: int = Path(..., ge=1),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Get tutoring session details"""
    require_school_membership(db, current_user.id, school_id)

    session = db.scalar(
        select(TutoringSession).where(
            and_(TutoringSession.id == session_id, TutoringSession.school_id == school_id)
        )
    )
    if not session:
        raise HTTPException(status_code=404, detail="Tutoring session not found")
    return session


@router.post(
    "/{school_id}/tutoring/{session_id}/book",
    response_model=TutoringSessionRead,
    summary="Book a tutoring session",
    description="Book an open tutoring session.",
)
def book_tutoring_session(
    school_id: int = Path(..., ge=1),
    session_id: int = Path(..., ge=1),
    payload: TutoringBooking = Body(default=None),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Book a tutoring session"""
    require_school_membership(db, current_user.id, school_id)

    session = db.scalar(
        select(TutoringSession).where(
            and_(TutoringSession.id == session_id, TutoringSession.school_id == school_id)
        )
    )
    if not session:
        raise HTTPException(status_code=404, detail="Tutoring session not found")

    if session.status != "open":
        raise HTTPException(status_code=400, detail="This session is not available for booking")

    if session.tutor_id == current_user.id:
        raise HTTPException(status_code=400, detail="You cannot book your own tutoring session")

    session.student_id = current_user.id
    session.status = "booked"
    db.commit()
    db.refresh(session)
    return session


@router.patch(
    "/{school_id}/tutoring/{session_id}",
    response_model=TutoringSessionRead,
    summary="Update tutoring session",
)
def update_tutoring_session(
    school_id: int = Path(..., ge=1),
    session_id: int = Path(..., ge=1),
    payload: TutoringSessionUpdate = Body(...),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Update a tutoring session (only tutor can update)"""
    session = db.scalar(
        select(TutoringSession).where(
            and_(TutoringSession.id == session_id, TutoringSession.school_id == school_id)
        )
    )
    if not session:
        raise HTTPException(status_code=404, detail="Tutoring session not found")

    if session.tutor_id != current_user.id:
        raise HTTPException(status_code=403, detail="You can only edit your own tutoring sessions")

    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(session, field, value)

    db.commit()
    db.refresh(session)
    return session


# ═══════════════════════════════════════════════════════════════════════════════
#                          SHARED TEST ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@router.get(
    "/{school_id}/tests",
    response_model=SharedTestList,
    summary="List shared tests",
    description="Get shared tests. Filter by subject or test type.",
)
def list_shared_tests(
    school_id: int = Path(..., ge=1),
    page: int = Query(1, ge=1),
    subject: Optional[str] = Query(None, description="Filter by subject"),
    test_type: Optional[str] = Query(None, pattern="^(quiz|midterm|final|exam|homework)$"),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """List shared tests"""
    require_school_membership(db, current_user.id, school_id)

    query = select(SharedTest).where(SharedTest.school_id == school_id)
    count_query = select(func.count(SharedTest.id)).where(SharedTest.school_id == school_id)

    if subject:
        query = query.where(SharedTest.subject.ilike(f"%{subject}%"))
        count_query = count_query.where(SharedTest.subject.ilike(f"%{subject}%"))

    if test_type:
        query = query.where(SharedTest.test_type == test_type)
        count_query = count_query.where(SharedTest.test_type == test_type)

    total = db.scalar(count_query)
    total_pages = (total + PAGE_SIZE - 1) // PAGE_SIZE if total > 0 else 0

    tests = db.scalars(
        query.order_by(desc(SharedTest.created_at))
        .limit(PAGE_SIZE)
        .offset((page - 1) * PAGE_SIZE)
    ).all()

    return SharedTestList(
        items=tests,
        total=total,
        page=page,
        page_size=PAGE_SIZE,
        total_pages=total_pages
    )


@router.post(
    "/{school_id}/tests",
    response_model=SharedTestRead,
    status_code=status.HTTP_201_CREATED,
    summary="Share a test",
    description="Share a past test/exam with the school.",
)
@limiter.limit("10/hour")
def create_shared_test(
    request: Request,
    school_id: int = Path(..., ge=1),
    payload: SharedTestCreate = Body(...),
    file_url: str = Body(..., description="URL to the uploaded test file"),
    solution_url: Optional[str] = Body(None, description="URL to solution file"),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Share a test"""
    require_school_membership(db, current_user.id, school_id)

    test = SharedTest(
        school_id=school_id,
        author_id=current_user.id,
        file_url=file_url,
        solution_url=solution_url,
        **payload.model_dump()
    )
    db.add(test)
    db.commit()
    db.refresh(test)
    return test


@router.get(
    "/{school_id}/tests/{test_id}",
    response_model=SharedTestRead,
    summary="Get test details",
)
def get_shared_test(
    school_id: int = Path(..., ge=1),
    test_id: int = Path(..., ge=1),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Get shared test details"""
    require_school_membership(db, current_user.id, school_id)

    test = db.scalar(
        select(SharedTest).where(
            and_(SharedTest.id == test_id, SharedTest.school_id == school_id)
        )
    )
    if not test:
        raise HTTPException(status_code=404, detail="Test not found")

    # Increment download count
    test.download_count += 1
    db.commit()
    db.refresh(test)
    return test


@router.delete(
    "/{school_id}/tests/{test_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete shared test",
)
def delete_shared_test(
    school_id: int = Path(..., ge=1),
    test_id: int = Path(..., ge=1),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Delete a shared test"""
    test = db.scalar(
        select(SharedTest).where(
            and_(SharedTest.id == test_id, SharedTest.school_id == school_id)
        )
    )
    if not test:
        raise HTTPException(status_code=404, detail="Test not found")

    # Allow author or admin to delete
    if test.author_id != current_user.id:
        membership = get_user_membership(db, current_user.id, school_id)
        if not membership or membership.role not in ("admin", "moderator"):
            raise HTTPException(status_code=403, detail="You can only delete your own tests")

    db.delete(test)
    db.commit()


# ═══════════════════════════════════════════════════════════════════════════════
#                              STATISTICS ENDPOINT
# ═══════════════════════════════════════════════════════════════════════════════

@router.get(
    "/{school_id}/stats",
    summary="Get school statistics",
    description="Get statistics about school activity.",
)
def get_school_stats(
    school_id: int = Path(..., ge=1),
    db: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Get school statistics"""
    require_school_membership(db, current_user.id, school_id)

    member_count = db.scalar(
        select(func.count(SchoolMembership.id)).where(
            and_(
                SchoolMembership.school_id == school_id,
                SchoolMembership.status == "approved"
            )
        )
    )

    note_count = db.scalar(
        select(func.count(Note.id)).where(Note.school_id == school_id)
    )

    tutoring_count = db.scalar(
        select(func.count(TutoringSession.id)).where(
            and_(
                TutoringSession.school_id == school_id,
                TutoringSession.status == "open"
            )
        )
    )

    test_count = db.scalar(
        select(func.count(SharedTest.id)).where(SharedTest.school_id == school_id)
    )

    return {
        "member_count": member_count,
        "note_count": note_count,
        "open_tutoring_sessions": tutoring_count,
        "shared_tests": test_count,
    }
