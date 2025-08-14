# 🚨 Security Issue: Hardcoded Secrets
SECRET_KEY = "supersecretkey123"

# 🚨 Security Issue: Hardcoded Credentials
DATABASE_URL = "mysql://admin:password123@localhost/mydb"

# 🚨 Security Issue: No Input Validation
username = input("Enter username: ")
password = input("Enter password: ")

# 🚨 Security Issue: Storing Passwords in Plaintext
user_data = {"username": username, "password": password}

# 🚨 Security Issue: SQL Injection Risk (Using raw SQL)
import sqlite3
conn = sqlite3.connect("users.db")
cursor = conn.cursor()

# 🚨 SQL Injection Possible: User input directly inserted into query
cursor.execute(f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'")

# 🚨 No Error Handling
result = cursor.fetchall()
print("Login Successful!" if result else "Login Failed!")

conn.close()
