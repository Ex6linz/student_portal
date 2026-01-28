"""add schools notes tutoring and tests

Revision ID: e1a2b3c4d5e6
Revises: 4afff5d00952
Create Date: 2026-01-28 10:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = 'e1a2b3c4d5e6'
down_revision: Union[str, None] = '4afff5d00952'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add schools, notes, tutoring sessions, shared tests tables and update users/topics."""

    # Add email_confirmed fields to users table
    op.add_column('users', sa.Column('email_confirmed', sa.Boolean(), nullable=False, server_default='false'))
    op.add_column('users', sa.Column('email_confirmed_at', sa.DateTime(timezone=True), nullable=True))

    # Create schools table
    op.create_table('schools',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(200), nullable=False, index=True),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('address', sa.String(500), nullable=True),
        sa.Column('website', sa.String(255), nullable=True),
        sa.Column('logo_url', sa.String(500), nullable=True),
        sa.Column('is_verified', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('created_by', postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_schools_name', 'schools', ['name'])

    # Create school_memberships table
    op.create_table('school_memberships',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', postgresql.UUID(as_uuid=True), nullable=False, index=True),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('role', sa.String(20), nullable=False, server_default='member'),
        sa.Column('status', sa.String(20), nullable=False, server_default='pending'),
        sa.Column('joined_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('approved_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['school_id'], ['schools.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('user_id', 'school_id', name='uq_school_membership_user_school')
    )
    op.create_index('ix_school_memberships_school_status', 'school_memberships', ['school_id', 'status'])

    # Create forum_categories table
    op.create_table('forum_categories',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(100), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('color', sa.String(7), nullable=True),
        sa.Column('icon', sa.String(50), nullable=True),
        sa.Column('display_order', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['school_id'], ['schools.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('school_id', 'name', name='uq_forum_category_school_name')
    )

    # Add school_id and category_id to topics table
    op.add_column('topics', sa.Column('school_id', sa.Integer(), nullable=True, index=True))
    op.add_column('topics', sa.Column('category_id', sa.Integer(), nullable=True, index=True))
    op.add_column('topics', sa.Column('is_pinned', sa.Boolean(), nullable=False, server_default='false'))
    op.add_column('topics', sa.Column('is_locked', sa.Boolean(), nullable=False, server_default='false'))
    op.create_foreign_key('fk_topics_school_id', 'topics', 'schools', ['school_id'], ['id'], ondelete='CASCADE')
    op.create_foreign_key('fk_topics_category_id', 'topics', 'forum_categories', ['category_id'], ['id'], ondelete='SET NULL')

    # Create notes table
    op.create_table('notes',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('author_id', postgresql.UUID(as_uuid=True), nullable=False, index=True),
        sa.Column('title', sa.String(200), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('content', sa.Text(), nullable=True),
        sa.Column('subject', sa.String(100), nullable=False, index=True),
        sa.Column('file_url', sa.String(500), nullable=True),
        sa.Column('file_type', sa.String(50), nullable=True),
        sa.Column('download_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('is_public', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['school_id'], ['schools.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['author_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_notes_school_subject', 'notes', ['school_id', 'subject'])

    # Create tutoring_sessions table
    op.create_table('tutoring_sessions',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('tutor_id', postgresql.UUID(as_uuid=True), nullable=False, index=True),
        sa.Column('student_id', postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column('subject', sa.String(100), nullable=False, index=True),
        sa.Column('title', sa.String(200), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('session_type', sa.String(20), nullable=False, server_default='offer'),
        sa.Column('scheduled_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('duration_minutes', sa.Integer(), nullable=False, server_default='60'),
        sa.Column('location', sa.String(200), nullable=True),
        sa.Column('max_students', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('status', sa.String(20), nullable=False, server_default='open'),
        sa.Column('is_free', sa.Boolean(), nullable=False, server_default='true'),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['school_id'], ['schools.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tutor_id'], ['users.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['student_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_tutoring_sessions_school_subject', 'tutoring_sessions', ['school_id', 'subject'])
    op.create_index('ix_tutoring_sessions_status', 'tutoring_sessions', ['status'])

    # Create shared_tests table
    op.create_table('shared_tests',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('school_id', sa.Integer(), nullable=False),
        sa.Column('author_id', postgresql.UUID(as_uuid=True), nullable=False, index=True),
        sa.Column('title', sa.String(200), nullable=False),
        sa.Column('subject', sa.String(100), nullable=False, index=True),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('professor_name', sa.String(100), nullable=True),
        sa.Column('test_date', sa.DateTime(timezone=True), nullable=True),
        sa.Column('test_type', sa.String(20), nullable=False, server_default='exam'),
        sa.Column('file_url', sa.String(500), nullable=False),
        sa.Column('file_type', sa.String(50), nullable=True),
        sa.Column('solution_url', sa.String(500), nullable=True),
        sa.Column('has_solutions', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('difficulty_rating', sa.Integer(), nullable=True),
        sa.Column('download_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('is_verified', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['school_id'], ['schools.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['author_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_shared_tests_school_subject', 'shared_tests', ['school_id', 'subject'])


def downgrade() -> None:
    """Remove schools and related tables."""
    # Drop shared_tests table
    op.drop_index('ix_shared_tests_school_subject', table_name='shared_tests')
    op.drop_table('shared_tests')

    # Drop tutoring_sessions table
    op.drop_index('ix_tutoring_sessions_status', table_name='tutoring_sessions')
    op.drop_index('ix_tutoring_sessions_school_subject', table_name='tutoring_sessions')
    op.drop_table('tutoring_sessions')

    # Drop notes table
    op.drop_index('ix_notes_school_subject', table_name='notes')
    op.drop_table('notes')

    # Remove columns from topics
    op.drop_constraint('fk_topics_category_id', 'topics', type_='foreignkey')
    op.drop_constraint('fk_topics_school_id', 'topics', type_='foreignkey')
    op.drop_column('topics', 'is_locked')
    op.drop_column('topics', 'is_pinned')
    op.drop_column('topics', 'category_id')
    op.drop_column('topics', 'school_id')

    # Drop forum_categories table
    op.drop_table('forum_categories')

    # Drop school_memberships table
    op.drop_index('ix_school_memberships_school_status', table_name='school_memberships')
    op.drop_table('school_memberships')

    # Drop schools table
    op.drop_index('ix_schools_name', table_name='schools')
    op.drop_table('schools')

    # Remove columns from users
    op.drop_column('users', 'email_confirmed_at')
    op.drop_column('users', 'email_confirmed')
