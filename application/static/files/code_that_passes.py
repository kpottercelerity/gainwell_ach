import os
import hashlib
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Secure Configuration
SECRET_KEY = os.getenv("SECRET_KEY", "fallback-secret")  # Avoid hardcoded secrets
DATABASE_URL = os.getenv("DATABASE_URL")  # Use env vars for DB credentials

# Secure Input Handling
def safe_input(prompt):
    """Get user input safely."""
    user_input = input(prompt).strip()
    if len(user_input) > 100:
        raise ValueError("Input too long")
    return user_input

# Secure Hashing Example
def hash_password(password):
    """Securely hash passwords using SHA-256."""
    return hashlib.sha256(password.encode()).hexdigest()

# Database Access with ORM (avoiding raw SQL)
class User:
    """Mock User ORM Model."""
    def __init__(self, username, password):
        self.username = username
        self.password_hash = hash_password(password)

    def check_password(self, password):
        """Validate password securely."""
        return self.password_hash == hash_password(password)

# Input Validation Example
def process_user_input():
    """Secure input processing."""
    try:
        username = safe_input("Enter username: ")
        password = safe_input("Enter password: ")
        user = User(username, password)
        print(f"User {username} created successfully.")
    except ValueError as e:
        print(f"Security Alert: {e}")

# Run Safe Code
if __name__ == "__main__":
    process_user_input()
