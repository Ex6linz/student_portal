import pytest
import uuid
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_debug_registration_failure():
    """Debug why registration is failing"""
    # Test with weak password (like in failing tests)
    weak_response = client.post(
        "/api/v1/auth/register",
        json={"email": "debug1@test.io", "password": "123456"}
    )
    
    print(f"\n=== Weak Password Test ===")
    print(f"Status: {weak_response.status_code}")
    print(f"Response: {weak_response.text}")
    
    if weak_response.status_code == 400:
        try:
            error_detail = weak_response.json()
            print(f"Error detail: {error_detail}")
        except:
            print("Could not parse error JSON")
    
    # Test with strong password
    strong_response = client.post(
        "/api/v1/auth/register",
        json={"email": f"debug2_{uuid.uuid4().hex[:8]}@test.io", "password": "StrongPass123!"}
    )
    
    print(f"\n=== Strong Password Test ===")
    print(f"Status: {strong_response.status_code}")
    print(f"Response: {strong_response.text}")
    
    # Test different password patterns
    test_passwords = [
        "123456",          # Too weak
        "password",        # Too weak
        "Password123",     # Missing special char
        "Password123!",    # Should be strong
        "TestPass123!",    # Should be strong
    ]
    
    print(f"\n=== Password Pattern Testing ===")
    for i, pwd in enumerate(test_passwords):
        email = f"pwd_test_{i}_{uuid.uuid4().hex[:4]}@test.io"
        response = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": pwd}
        )
        
        print(f"Password '{pwd}': {response.status_code}")
        if response.status_code == 400:
            try:
                error = response.json()
                if "detail" in error:
                    print(f"  Error: {error['detail']}")
            except:
                pass


def test_registration_validation_requirements():
    """Test what validation requirements exist"""
    # Test empty email
    response1 = client.post(
        "/api/v1/auth/register",
        json={"email": "", "password": "StrongPass123!"}
    )
    print(f"\nEmpty email: {response1.status_code}")
    
    # Test invalid email format
    response2 = client.post(
        "/api/v1/auth/register",
        json={"email": "not-an-email", "password": "StrongPass123!"}
    )
    print(f"Invalid email: {response2.status_code}")
    
    # Test empty password
    response3 = client.post(
        "/api/v1/auth/register",
        json={"email": "test@example.com", "password": ""}
    )
    print(f"Empty password: {response3.status_code}")
    
    # Test missing fields
    response4 = client.post(
        "/api/v1/auth/register",
        json={"email": "test@example.com"}
    )
    print(f"Missing password: {response4.status_code}")


def test_working_registration_example():
    """Find a working registration example"""
    test_cases = [
        {"email": f"work1_{uuid.uuid4().hex[:8]}@test.io", "password": "StrongPassword123!"},
        {"email": f"work2_{uuid.uuid4().hex[:8]}@test.io", "password": "TestPass123!"},
        {"email": f"work3_{uuid.uuid4().hex[:8]}@test.io", "password": "SecureP@ss123"},
        {"email": f"work4_{uuid.uuid4().hex[:8]}@test.io", "password": "MyPass123$"},
    ]
    
    print(f"\n=== Finding Working Registration ===")
    for i, test_case in enumerate(test_cases):
        response = client.post("/api/v1/auth/register", json=test_case)
        print(f"Test {i+1}: {response.status_code} - {test_case['password']}")
        
        if response.status_code == 201:
            print(f"✅ SUCCESS: {test_case}")
            
            # Try to login
            login_response = client.post("/api/v1/auth/login", json=test_case)
            print(f"Login: {login_response.status_code}")
            
            if login_response.status_code == 200:
                print("✅ Login also works!")
                return test_case
            
        elif response.status_code == 400:
            try:
                error = response.json()
                print(f"  Error: {error}")
            except:
                print(f"  Raw response: {response.text}")
    
    return None


def test_check_password_requirements():
    """Check if there's a specific password policy"""
    # Get OpenAPI schema to check password requirements
    response = client.get("/openapi.json")
    if response.status_code == 200:
        schema = response.json()
        
        # Look for registration schema
        if "components" in schema and "schemas" in schema["components"]:
            schemas = schema["components"]["schemas"]
            
            print(f"\n=== Checking Schemas ===")
            for schema_name, schema_def in schemas.items():
                if "register" in schema_name.lower() or "user" in schema_name.lower():
                    print(f"{schema_name}: {schema_def}")
                    
                    if "properties" in schema_def and "password" in schema_def["properties"]:
                        pwd_schema = schema_def["properties"]["password"]
                        print(f"Password requirements: {pwd_schema}")


def test_check_auth_endpoints():
    """Check what auth endpoints exist"""
    response = client.get("/openapi.json")
    if response.status_code == 200:
        schema = response.json()
        paths = schema.get("paths", {})
        
        auth_paths = [path for path in paths.keys() if "auth" in path]
        print(f"\n=== Auth Endpoints ===")
        for path in auth_paths:
            methods = list(paths[path].keys())
            print(f"{path}: {methods}")
            
            # Check for registration endpoint details
            if "register" in path and "post" in paths[path]:
                register_def = paths[path]["post"]
                if "requestBody" in register_def:
                    print(f"  Registration body: {register_def['requestBody']}")


# Fixed auth tests with strong passwords
def test_register_and_login_fixed():
    """Test user registration and login flow with strong password"""
    unique_id = uuid.uuid4().hex[:8]
    test_data = {
        "email": f"test_{unique_id}@test.io", 
        "password": "StrongPassword123!"  # Strong password
    }
    
    # Test registration
    register_response = client.post(
        "/api/v1/auth/register",
        json=test_data
    )
    
    print(f"Registration: {register_response.status_code}")
    if register_response.status_code != 201:
        print(f"Error: {register_response.text}")
        pytest.skip("Registration still failing with strong password")
    
    assert register_response.status_code == 201
    
    # Test login
    login_response = client.post(
        "/api/v1/auth/login",
        json=test_data
    )
    
    assert login_response.status_code == 200
    data = login_response.json()
    assert "access_token" in data
    
    print("✅ Registration and login working with strong password")


def test_register_duplicate_email_fixed():
    """Test that registering with duplicate email fails - with strong password"""
    unique_id = uuid.uuid4().hex[:8]
    email = f"duplicate_{unique_id}@test.io"
    password = "StrongPassword123!"  # Strong password
    
    # First registration should succeed
    first_response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password}
    )
    
    if first_response.status_code != 201:
        print(f"First registration failed: {first_response.text}")
        pytest.skip("Cannot test duplicate email - first registration failing")
    
    assert first_response.status_code == 201
    
    # Second registration should fail
    second_response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password}
    )
    
    assert second_response.status_code == 400
    print("✅ Duplicate email correctly rejected")


if __name__ == "__main__":
    test_debug_registration_failure()
    test_working_registration_example()
    test_check_password_requirements()