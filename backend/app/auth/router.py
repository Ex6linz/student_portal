# app/auth/router.py
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4
import logging

from fastapi import APIRouter, Depends, HTTPException, status, Response, Cookie, Request
from fastapi import Body
from fastapi.responses import JSONResponse
from pydantic import EmailStr

from sqlalchemy.orm import Session
from sqlmodel import select

import jwt
from app.core.database import get_session
from app.auth import models, schemas, security
from app.core.config import settings
from app.core.limiter import limiter
from app.notifications.router import send_notification_to_user

# Import email tasks
from app.mail_service.tasks import send_confirmation_email, send_password_reset_email

router = APIRouter(tags=["auth"])

# Configure logging
logger = logging.getLogger(__name__)

_login_attempts: dict[str, list[datetime]] = {}

def _set_refresh_cookie(response: Response, token: str, max_age: int):
    response.set_cookie(
        "refresh_token",
        token,
        httponly=True,  # Change to True for production security
        secure=False,   # Set to True in production with HTTPS
        samesite="lax", # Change to "lax" for production
        max_age=max_age,
        path="/api/v1/auth",  # Fixed path to match your API structure
    )

# Add explicit OPTIONS handlers for main endpoints
#@router.options("/register")
#@router.options("/login")
#@router.options("/refresh")
#@router.options("/logout")
#@router.options("/confirm/request")
#@router.options("/password-reset")
#@router.options("/password-reset/confirm")
#async def handle_options():
#    """Handle preflight OPTIONS requests for CORS"""
#    return JSONResponse(
#        status_code=200,
#        content={"message": "OK"},
#        headers={
#            "Access-Control-Allow-Origin": "*",
#            "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
#            "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Requested-With",
#        }
#    )

def create_email_confirmation_token(user_id: UUID) -> str:
    """Create JWT token for email confirmation"""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "typ": "email_confirm", 
        "iat": now,
        "exp": now + timedelta(hours=24)  # 24 hour expiry
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)

def create_password_reset_token(user_id: UUID) -> str:
    """Create JWT token for password reset"""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "typ": "password_reset",
        "iat": now, 
        "exp": now + timedelta(hours=1)  # 1 hour expiry
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)

@router.post("/register", response_model=schemas.Token, status_code=201)
def register(user_in: schemas.UserCreate, db: Session = Depends(get_session)):
    exists = db.scalar(select(models.User).where(models.User.email == user_in.email))
    if exists:
        raise HTTPException(400, "E-mail already registered")
    
    user = models.User(
        id=uuid4(),
        email=user_in.email,
        hashed_password=security.hash_password(user_in.password),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    
    # Send confirmation email after successful registration
    try:
        confirmation_token = create_email_confirmation_token(user.id)
        
        # Send confirmation email asynchronously
        email_task = send_confirmation_email.delay(
            to=user.email,
            confirmation_token=confirmation_token,
            user_name=user.display_name or user.email.split('@')[0]  # Use display_name or email prefix
        )
        
        logger.info(f"Confirmation email queued for {user.email} (task: {email_task.id})")
        
    except Exception as e:
        logger.error(f"Failed to queue confirmation email for {user.email}: {e}")
        
    
    access = security.create_access_token(sub=user.id)
    return {"access_token": access, "token_type": "bearer"}

@router.post("/login", response_model=schemas.Token, status_code=status.HTTP_200_OK)
@limiter.limit("5/minute")
def login(
    request: Request,
    response: Response,
    user_in: schemas.UserLogin = Body(...),  # Removed optional typing
    db: Session = Depends(get_session),
):
    
    # Validate input
    if not user_in:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Login credentials required"
        )
    
    user = db.scalar(select(models.User).where(models.User.email == user_in.email))
    if not user or not security.verify_password(user_in.password, user.hashed_password):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Incorrect credentials")
    
    access_token = security.create_access_token(sub=str(user.id))

    jti = uuid4()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    db_rt = models.RefreshToken(
        id=jti,
        user_id=user.id,
        jti=jti,
        expires_at=expires,
        revoked=False,
        created_at=now,
    )
    db.add(db_rt)
    db.commit()

    refresh_jwt = security.create_refresh_token(sub=str(user.id), jti=jti)

    _set_refresh_cookie(
        response,
        refresh_jwt,
        max_age=int(timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS).total_seconds()),
    )

    return {"access_token": access_token, "token_type": "bearer"}

@router.post("/refresh", response_model=schemas.Token)
def refresh_token(
    response: Response,
    rt_cookie: str = Cookie(None, alias="refresh_token"),
    db: Session = Depends(get_session),
):
    if not rt_cookie:
        logger.warning("Refresh attempt with no refresh token cookie")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "No refresh token")
    
    try:
        payload = jwt.decode(
            rt_cookie, settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
        )
        if payload.get("typ") != "refresh":
            logger.warning(f"Invalid token type in refresh: {payload.get('typ')}")
            raise jwt.PyJWTError("Invalid token type")
        jti = UUID(payload["jti"])
    except jwt.PyJWTError as e:
        logger.warning(f"JWT decode error in refresh: {e}")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")

    db_rt = db.scalar(
        select(models.RefreshToken)
        .where(models.RefreshToken.jti == jti)
    )
    
    if not db_rt:
        logger.warning(f"Refresh token not found in database: {jti}")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token not found")
    
    if db_rt.revoked:
        logger.warning(f"Attempted use of revoked refresh token: {jti}")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token revoked")
    
    # FIX: Use consistent timezone-aware datetime comparison
    now = datetime.now(timezone.utc)
    
    # If expires_at is naive, make it timezone-aware (assuming UTC)
    expires_at = db_rt.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    
    if expires_at < now:
        logger.warning(f"Expired refresh token used: {jti}, expired at {expires_at}")
        # Clean up expired token
        db_rt.revoked = True
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token expired")

    # Revoke old token and create new one
    db_rt.revoked = True
    new_rt = models.RefreshToken.create_for_user(
        user_id=db_rt.user_id,
        days_valid=settings.REFRESH_TOKEN_EXPIRE_DAYS,
    )
    db.add(new_rt)
    db.commit()

@router.post("/logout", status_code=204)
def logout(
    response: Response,
    rt_cookie: str = Cookie(None, alias="refresh_token"),
    db: Session = Depends(get_session),
):
    if rt_cookie:
        try:
            payload = jwt.decode(
                rt_cookie, settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
            )
            jti = UUID(payload["jti"])
            
            db_rt = db.scalar(
                select(models.RefreshToken)
                .where(models.RefreshToken.jti == jti)
            )
            
            if db_rt:
                db_rt.revoked = True
                db.commit()
        except jwt.PyJWTError:
            pass
    
    response.delete_cookie("refresh_token", path="/api/v1/auth")
    return Response(status_code=status.HTTP_204_NO_CONTENT)

# ==================== EMAIL ENDPOINTS ====================

@router.post("/confirm/request", status_code=202)
@limiter.limit("5/minute")
def request_confirm(
    request: Request,
    email: EmailStr = Body(..., embed=True),
    db: Session = Depends(get_session)
):
    """Request email confirmation - generates EmailToken and sends confirmation email"""
    
    # Find user by email
    user = db.scalar(select(models.User).where(models.User.email == email))
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    try:
        # Generate unique JWT ID and expiration
        jti = str(uuid4())
        exp_time = datetime.utcnow() + timedelta(hours=24)  # 24 hour expiry
        
        # Create JWT token for email confirmation
        payload = {
            "sub": str(user.id),
            "typ": "confirm",
            "jti": jti,
            "iat": datetime.utcnow(),
            "exp": exp_time
        }
        confirmation_token = jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
        
        # Save EmailToken to database
        email_token = models.EmailToken(
            user_id=user.id,
            type="confirm",
            jti=jti,
            exp=exp_time
        )
        db.add(email_token)
        db.commit()
        db.refresh(email_token)
        
        # Send confirmation email asynchronously
        email_task = send_confirmation_email.delay(
            to=user.email,
            confirmation_token=confirmation_token,
            user_name=user.display_name or user.email.split('@')[0]
        )
        
        logger.info(
            f"Email confirmation requested for {user.email} "
            f"(token_id: {email_token.id}, task: {email_task.id})"
        )
        
        return {"message": "Confirmation email sent"}
        
    except Exception as e:
        logger.error(f"Failed to request email confirmation for {user.email}: {e}")
        # Rollback database changes if email sending fails
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to send confirmation email"
        )

@router.post("/password-reset", status_code=202)
@limiter.limit("3/minute")
def request_password_reset(
    request: Request,
    email: EmailStr = Body(..., embed=True),
    db: Session = Depends(get_session)
):
    """Request password reset email"""
    
    # Always return the same message for security (don't reveal if email exists)
    success_message = {"message": "If that email exists in our system, a password reset link has been sent"}
    
    # Find user by email
    user = db.scalar(select(models.User).where(models.User.email == email))
    
    if not user:
        logger.info(f"Password reset requested for non-existent email: {email}")
        return success_message
    
    try:
        # Generate unique JWT ID and expiration (shorter for security)
        jti = str(uuid4())
        exp_time = datetime.utcnow() + timedelta(hours=1)  # 1 hour expiry for resets
        
        # Create JWT token for password reset
        payload = {
            "sub": str(user.id),
            "typ": "reset", 
            "jti": jti,
            "iat": datetime.utcnow(),
            "exp": exp_time
        }
        reset_token = jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
        
        # Invalidate any existing reset tokens for this user
        existing_tokens = db.scalars(
            select(models.EmailToken).where(
                models.EmailToken.user_id == user.id,
                models.EmailToken.type == "reset"
            )
        ).all()
        
        for existing_token in existing_tokens:
            db.delete(existing_token)
        
        # Save new EmailToken to database
        email_token = models.EmailToken(
            user_id=user.id,
            type="reset",
            jti=jti,
            exp=exp_time
        )
        db.add(email_token)
        db.commit()
        db.refresh(email_token)
        
        # Send password reset email asynchronously
        email_task = send_password_reset_email.delay(
            to=user.email,
            reset_token=reset_token,
            user_name=user.display_name or user.email.split('@')[0]
        )
        
        logger.info(
            f"Password reset requested for {user.email} "
            f"(token_id: {email_token.id}, task: {email_task.id})"
        )
        
    except Exception as e:
        logger.error(f"Failed to process password reset for {user.email}: {e}")
        # Rollback database changes if something fails
        db.rollback()
        # Still return success message for security
    
    return success_message

@router.post("/password-reset/confirm", status_code=200)
def confirm_password_reset(
    token: str = Body(...),
    new_password: str = Body(..., min_length=6, max_length=128),
    db: Session = Depends(get_session)
):
    """Confirm password reset with token and set new password"""
    
    try:
        # Decode and validate JWT token
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM]
        )
        
        # Verify token type
        if payload.get("typ") != "reset":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid token type"
            )
        
        user_id = UUID(payload["sub"])
        jti = payload["jti"]
        
        # Find the EmailToken in database
        email_token = db.scalar(
            select(models.EmailToken).where(
                models.EmailToken.user_id == user_id,
                models.EmailToken.type == "reset",
                models.EmailToken.jti == jti
            )
        )
        
        if not email_token:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Reset token not found or already used"
            )
        
        # Check if token is expired
        if email_token.is_expired():
            # Clean up expired token
            db.delete(email_token)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Reset token has expired"
            )
        
        # Find user
        user = db.scalar(select(models.User).where(models.User.id == user_id))
        if not user:
            # Clean up orphaned token
            db.delete(email_token)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found"
            )
        
        # Validate password (additional validation beyond Pydantic)
        if len(new_password.strip()) < 6:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Password must be at least 6 characters long"
            )
        
        # Update user password
        user.hashed_password = security.hash_password(new_password)
        
        # Delete all reset tokens for this user (cleanup)
        reset_tokens = db.scalars(
            select(models.EmailToken).where(
                models.EmailToken.user_id == user.id,
                models.EmailToken.type == "reset"
            )
        ).all()
        
        for reset_token in reset_tokens:
            db.delete(reset_token)
        
        # Optional: Revoke all refresh tokens to force re-login (security measure)
        refresh_tokens = db.scalars(
            select(models.RefreshToken).where(
                models.RefreshToken.user_id == user.id,
                models.RefreshToken.revoked == False
            )
        ).all()
        
        for refresh_token in refresh_tokens:
            refresh_token.revoked = True
        
        db.commit()
        
        logger.info(f"Password reset completed for user {user.email}")
        
        return {"message": "Password reset successfully"}
        
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset token has expired"
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid reset token"
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid token format"
        )
    except Exception as e:
        logger.error(f"Unexpected error during password reset: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error during password reset"
        )

@router.get("/confirm/{token}", status_code=200)
def confirm_email_get(
    token: str,
    db: Session = Depends(get_session)
):
    """Confirm email address with token (GET method for direct link access)"""
    
    try:
        # Decode and validate JWT token
        payload = jwt.decode(
            token, 
            settings.SECRET_KEY, 
            algorithms=[settings.ALGORITHM]
        )
        
        # Verify token type
        if payload.get("typ") != "confirm":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid token type"
            )
        
        user_id = UUID(payload["sub"])
        jti = payload["jti"]
        
        # Find the EmailToken in database
        email_token = db.scalar(
            select(models.EmailToken).where(
                models.EmailToken.user_id == user_id,
                models.EmailToken.type == "confirm",
                models.EmailToken.jti == jti
            )
        )
        
        if not email_token:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Confirmation token not found or already used"
            )
        
        # Check if token is expired using the model's method
        if email_token.is_expired():
            # Clean up expired token
            db.delete(email_token)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Confirmation token has expired"
            )
        
        # Find user
        user = db.scalar(select(models.User).where(models.User.id == user_id))
        if not user:
            # Clean up orphaned token
            db.delete(email_token)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found"
            )
        
        # Mark user as verified
        # Note: Add is_verified field to User model
        # user.is_verified = True
        # user.email_verified_at = datetime.utcnow()
        
        # Delete the used token
        db.delete(email_token)
        db.commit()
        
        logger.info(f"Email confirmed via GET for user {user.email} (token: {email_token.id})")
        
        return {"message": "Email confirmed"}
        
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirmation token has expired"
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid confirmation token"
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid token format"
        )
    except Exception as e:
        logger.error(f"Unexpected error during email confirmation: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error during confirmation"
        )

@router.post("/confirm-email")
def confirm_email_post(
    token: str = Body(..., embed=True),
    db: Session = Depends(get_session)
):
    """Confirm email address with token (POST method)"""
    
    try:
        # Decode and validate token
        payload = jwt.decode(
            token, 
            settings.SECRET_KEY, 
            algorithms=[settings.ALGORITHM]
        )
        
        if payload.get("typ") != "confirm":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid token type"
            )
        
        user_id = UUID(payload["sub"])
        jti = payload["jti"]
        
        # Find the EmailToken in database
        email_token = db.scalar(
            select(models.EmailToken).where(
                models.EmailToken.user_id == user_id,
                models.EmailToken.type == "confirm",
                models.EmailToken.jti == jti
            )
        )
        
        if not email_token:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired confirmation token"
            )
        
        # Check if token is expired
        if email_token.is_expired():
            # Clean up expired token
            db.delete(email_token)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Confirmation token has expired"
            )
        
        # Find user
        user = db.scalar(select(models.User).where(models.User.id == user_id))
        if not user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found"
            )
        
        # Mark email as confirmed (add these fields to User model in the future)
        # user.email_confirmed = True
        # user.email_confirmed_at = datetime.utcnow()
        
        # Remove the used token
        db.delete(email_token)
        db.commit()
        
        logger.info(f"Email confirmed for user {user.email}")
        
        return {"message": "Email confirmed successfully"}
        
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Confirmation token has expired"
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid confirmation token"
        )