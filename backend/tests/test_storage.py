import pytest
import tempfile
import shutil
from pathlib import Path
from unittest.mock import patch, Mock
from io import BytesIO
import uuid

from fastapi.testclient import TestClient
from fastapi import UploadFile, HTTPException
from app.core.storage import save_file, delete_file, get_file_url, file_exists, get_file_size
from app.main import app


@pytest.fixture
def client():
    """Create test client"""
    return TestClient(app)


@pytest.fixture
def temp_upload_dir():
    """Create temporary directory for testing"""
    temp_path = tempfile.mkdtemp()
    yield temp_path
    shutil.rmtree(temp_path)


@pytest.fixture
def mock_upload_file():
    """Create mock UploadFile"""
    file_content = b"test file content"
    file_obj = BytesIO(file_content)
    
    # Fixed: Use 'headers' parameter instead of 'content_type'
    upload_file = UploadFile(
        filename="test.jpg",
        file=file_obj,
        headers={"content-type": "image/jpeg"}
    )
    return upload_file


@pytest.fixture
def test_file_data():
    """Create test file data for HTTP upload"""
    return {
        "filename": "test.jpg",
        "content": b"test file content",
        "content_type": "image/jpeg"
    }


@pytest.fixture
def mock_user():
    """Create mock user"""
    mock_user = Mock()
    mock_user.id = uuid.uuid4()
    mock_user.email = "test@example.com"
    mock_user.username = "testuser"
    return mock_user


@pytest.fixture
def client_with_auth(mock_user):
    """Create test client with mocked authentication"""
    from app.auth.deps import get_current_user
    from app.core.database import get_session
    
    def override_get_current_user():
        return mock_user
    
    def override_get_session():
        mock_session = Mock()
        mock_session.add = Mock()
        mock_session.commit = Mock()
        mock_session.refresh = Mock(side_effect=lambda obj: setattr(obj, 'id', uuid.uuid4()))
        mock_session.get = Mock()
        mock_session.scalar = Mock()
        mock_session.scalars = Mock()
        mock_session.delete = Mock()
        return mock_session
    
    app.dependency_overrides[get_current_user] = override_get_current_user
    app.dependency_overrides[get_session] = override_get_session
    
    yield TestClient(app)
    
    # Clean up overrides
    app.dependency_overrides.clear()


class TestLocalStorage:
    
    def test_save_file_success(self, temp_upload_dir, mock_upload_file):
        """Test successful file save"""
        with patch('app.core.storage.settings') as mock_settings:
            mock_settings.UPLOAD_PATH = temp_upload_dir
            mock_settings.UPLOAD_URL = "/test-uploads"
            mock_settings.MAX_FILE_SIZE = 10 * 1024 * 1024
            
            url, local_path, generated_filename = save_file(mock_upload_file, "avatar")
            
            # Check that file was created
            assert Path(local_path).exists()
            
            # Check URL format
            assert url.startswith("/test-uploads/avatar/")
            assert url.endswith("_test.jpg")
            
            # Check that generated filename is different from original
            assert generated_filename != "test.jpg"
            assert generated_filename.endswith("_test.jpg")
            
            # Check file content
            with open(local_path, "rb") as f:
                assert f.read() == b"test file content"
    
    def test_save_file_invalid_purpose(self, mock_upload_file):
        """Test save_file with invalid purpose"""
        with pytest.raises(HTTPException) as exc_info:
            save_file(mock_upload_file, "invalid")
        
        assert exc_info.value.status_code == 400
        assert "Purpose must be one of" in str(exc_info.value.detail)
    
    def test_save_file_no_filename(self):
        """Test save_file with no filename"""
        file_obj = BytesIO(b"content")
        upload_file = UploadFile(filename=None, file=file_obj)
        
        with pytest.raises(HTTPException) as exc_info:
            save_file(upload_file, "avatar")
        
        assert exc_info.value.status_code == 400
        assert "Filename is required" in str(exc_info.value.detail)
    
    def test_delete_file_success(self, temp_upload_dir, mock_upload_file):
        """Test successful file deletion"""
        with patch('app.core.storage.settings') as mock_settings:
            mock_settings.UPLOAD_PATH = temp_upload_dir
            mock_settings.UPLOAD_URL = "/test-uploads"
            
            # Save file first
            url, local_path, generated_filename = save_file(mock_upload_file, "post")
            assert Path(local_path).exists()
            
            # Delete file
            result = delete_file(local_path)
            assert result is True
            assert not Path(local_path).exists()
    
    def test_delete_nonexistent_file(self):
        """Test deleting non-existent file"""
        result = delete_file("/nonexistent/path/file.jpg")
        assert result is False
    
    def test_get_file_url(self, temp_upload_dir):
        """Test URL generation"""
        with patch('app.core.storage.settings') as mock_settings:
            mock_settings.UPLOAD_PATH = temp_upload_dir
            mock_settings.UPLOAD_URL = "/test-uploads"
            
            local_path = f"{temp_upload_dir}/avatar/test_file.jpg"
            url = get_file_url(local_path)
            assert url == "/test-uploads/avatar/test_file.jpg"
    
    def test_file_exists(self, temp_upload_dir, mock_upload_file):
        """Test file existence check"""
        with patch('app.core.storage.settings') as mock_settings:
            mock_settings.UPLOAD_PATH = temp_upload_dir
            mock_settings.UPLOAD_URL = "/test-uploads"
            
            # Save file
            url, local_path, generated_filename = save_file(mock_upload_file, "other")
            
            # Check existence
            assert file_exists(local_path) is True
            assert file_exists("/nonexistent/file.jpg") is False
    
    def test_get_file_size(self, temp_upload_dir, mock_upload_file):
        """Test file size retrieval"""
        with patch('app.core.storage.settings') as mock_settings:
            mock_settings.UPLOAD_PATH = temp_upload_dir
            mock_settings.UPLOAD_URL = "/test-uploads"
            
            # Save file
            url, local_path, generated_filename = save_file(mock_upload_file, "post")
            
            # Check size
            size = get_file_size(local_path)
            assert size == len(b"test file content")
            
            # Non-existent file
            assert get_file_size("/nonexistent/file.jpg") == 0


class TestMediaEndpoints:
    """Test media endpoints with mocked dependencies"""
    
    def test_upload_endpoint_success(self, client_with_auth, temp_upload_dir, test_file_data):
        """Test file upload endpoint"""
        with patch('app.core.storage.settings') as mock_settings, \
             patch('app.media.router.settings') as mock_media_settings, \
             patch('app.media.tasks.generate_thumbnail') as mock_task:
            
            # Setup storage settings
            mock_settings.UPLOAD_PATH = temp_upload_dir
            mock_settings.UPLOAD_URL = "/test-uploads"
            mock_settings.MAX_FILE_SIZE = 10 * 1024 * 1024
            mock_media_settings.UPLOAD_PATH = temp_upload_dir
            
            # Mock Celery task to avoid ImportError
            mock_task.delay.return_value = Mock(id="mock-task-id")
            
            files = {
                "file": (
                    test_file_data["filename"],
                    BytesIO(test_file_data["content"]),
                    test_file_data["content_type"]
                )
            }
            
            response = client_with_auth.post(
                "/api/v1/media/",
                files=files,
                data={"purpose": "avatar"}
            )
            
            assert response.status_code == 201
            data = response.json()
            assert "id" in data
            assert "url" in data
            assert data["url"].startswith("/test-uploads/avatar/")
    
    def test_upload_endpoint_invalid_mime(self, client_with_auth):
        """Test upload with invalid MIME type"""
        with patch('app.media.tasks.generate_thumbnail') as mock_task:
            mock_task.delay.return_value = Mock(id="mock-task-id")
            
            files = {
                "file": ("test.txt", BytesIO(b"text content"), "text/plain")
            }
            
            response = client_with_auth.post(
                "/api/v1/media/",
                files=files,
                data={"purpose": "post"}
            )
            
            assert response.status_code == 422
            assert "Invalid file type" in response.json()["detail"]
    
    def test_upload_endpoint_too_large(self, client_with_auth):
        """Test upload with file too large"""
        with patch('app.media.tasks.generate_thumbnail') as mock_task:
            mock_task.delay.return_value = Mock(id="mock-task-id")
            
            large_content = b"x" * 6000000  # 6MB (exceeds 5MB limit)
            files = {
                "file": ("large.jpg", BytesIO(large_content), "image/jpeg")
            }
            
            response = client_with_auth.post(
                "/api/v1/media/",
                files=files,
                data={"purpose": "post"}
            )
            
            assert response.status_code == 413
            assert "File too large" in response.json()["detail"]
    
    def test_upload_endpoint_no_file(self, client_with_auth):
        """Test upload endpoint with no file"""
        with patch('app.media.tasks.generate_thumbnail') as mock_task:
            mock_task.delay.return_value = Mock(id="mock-task-id")
            
            response = client_with_auth.post(
                "/api/v1/media/",
                data={"purpose": "avatar"}
            )
            
            assert response.status_code == 422
    
    def test_get_media_metadata_endpoint(self, mock_user):
        """Test get media metadata endpoint"""
        from app.auth.deps import get_current_user
        from app.core.database import get_session
        
        # Create mock media object
        mock_media = Mock()
        mock_media.id = uuid.uuid4()
        mock_media.filename = "test_file.jpg"
        mock_media.purpose = "avatar"
        mock_media.mime = "image/jpeg"
        mock_media.size = 1024
        mock_media.width = 100
        mock_media.height = 100
        mock_media.thumb_url = None
        mock_media.created_at = "2024-01-01T00:00:00"
        
        def override_get_session():
            mock_session = Mock()
            mock_session.get.return_value = mock_media
            return mock_session
        
        app.dependency_overrides[get_session] = override_get_session
        
        with patch('app.media.router.settings') as mock_settings:
            mock_settings.UPLOAD_PATH = "/test/uploads"
            
            client = TestClient(app)
            response = client.get(f"/api/v1/media/{mock_media.id}")
            
            assert response.status_code == 200
            data = response.json()
            assert data["id"] == str(mock_media.id)
            assert data["mime"] == "image/jpeg"
        
        # Clean up
        app.dependency_overrides.clear()
    
    def test_get_media_not_found(self):
        """Test get media metadata for non-existent file"""
        from app.core.database import get_session
        
        def override_get_session():
            mock_session = Mock()
            mock_session.get.return_value = None  # Media not found
            return mock_session
        
        app.dependency_overrides[get_session] = override_get_session
        
        fake_id = str(uuid.uuid4())
        client = TestClient(app)
        response = client.get(f"/api/v1/media/{fake_id}")
        
        assert response.status_code == 404
        assert "Media not found" in response.json()["detail"]
        
        # Clean up
        app.dependency_overrides.clear()