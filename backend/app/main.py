import os
from fastapi import FastAPI
from fastapi_limiter import FastAPILimiter
from fastapi.middleware.cors import CORSMiddleware
import redis.asyncio as redis
from app.core.limiter import limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from app.auth.router import router as auth_router
from app.core.database import init_db
from app.users.router import router as users_router
from app.forum.router import router as forum_router
from app.media.router import router as media_router
from app.notifications.router import router as websocket_router
from app.schools.router import router as schools_router

# Import email router
from app.mail_service.router import router as email_router

app = FastAPI(title="Student Portal API", version="0.1.0")

# Set up SlowAPI limiter
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# IMPROVED CORS Configuration - Place this BEFORE router includes
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:8080", 
        "http://127.0.0.1:3000",
        "http://127.0.0.1:8080",
        "http://localhost:5173",  # Vite default port
        "http://127.0.0.1:5173",
        # Add your production domains here
        # "https://yourdomain.com",
        # "https://www.yourdomain.com",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
    allow_headers=[
        "Accept",
        "Accept-Language", 
        "Content-Language",
        "Content-Type",
        "Authorization",
        "X-Requested-With",
        "X-CSRF-Token",
        "X-Request-Time",
        "Cache-Control",
        "Access-Control-Request-Method",
        "Access-Control-Request-Headers",
    ],
    expose_headers=["*"],
    max_age=86400,  # Cache preflight requests for 24 hours
)

@app.middleware("http")
async def debug_requests(request, call_next):
    print(f"Request: {request.method} {request.url}")
    print(f"Headers: {dict(request.headers)}")
    
    response = await call_next(request)
    
    print(f"Response status: {response.status_code}")
    return response

@app.on_event("startup")
async def startup():
    print("Starting up Student Portal API...")
    
    # Initialize database
    try:
        init_db()
        print("Database initialized successfully")
    except Exception as e:
        print(f"Database initialization failed: {e}")
    
    # Clear slowapi limiter storage
    try:
        limiter._storage.clear()
        print("SlowAPI limiter storage cleared")
    except Exception as e:
        print(f"Failed to clear limiter storage: {e}")
    
    # Initialize FastAPILimiter with Redis
    redis_url = os.getenv("REDIS_URL", "redis://localhost:6379")
    try:
        redis_client = redis.from_url(redis_url, encoding="utf-8", decode_responses=True)
        # Test the connection
        await redis_client.ping()
        await FastAPILimiter.init(redis_client)
        print("FastAPILimiter initialized successfully")
    except Exception as e:
        print(f"Failed to initialize FastAPILimiter: {e}")
        print("Continuing without rate limiting...")

@app.on_event("shutdown")
async def shutdown():
    print("Shutting down Student Portal API...")
    # Clean up FastAPILimiter
    try:
        await FastAPILimiter.close()
        print("FastAPILimiter closed successfully")
    except Exception as e:
        print(f"Error closing FastAPILimiter: {e}")

# Health check endpoint
@app.get("/health")
async def health_check():
    return {"status": "healthy", "message": "Student Portal API is running"}

# Include all routers
app.include_router(auth_router, prefix="/api/v1/auth", tags=["auth"])
app.include_router(users_router, prefix="/api/v1/users", tags=["users"])
app.include_router(forum_router, prefix="/api/v1/forum", tags=["forum"])
app.include_router(media_router, prefix="/api/v1/media", tags=["media"])
app.include_router(email_router, prefix="/api/v1/email", tags=["email"])
app.include_router(schools_router, prefix="/api/v1/schools", tags=["schools"])
app.include_router(websocket_router) 