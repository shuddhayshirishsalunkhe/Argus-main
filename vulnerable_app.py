"""
Vulnerable Application Sample
Contains all 5 target security vulnerabilities for static detector validation:
- CWE-798: Exposed API Credential / Hardcoded Secrets
- CWE-89: SQL Injection (built across multiple lines)
- CWE-78: OS Command Injection (built across multiple lines)
- CWE-95: Dynamic Code Execution (eval)
- CWE-22: Path Traversal (unsanitized file open)
"""
import os
import sqlite3
import subprocess

# 1. CWE-798: Hardcoded Secrets & API Keys
AWS_SECRET_KEY = "AKIA1234567890ABCDEF"
GITHUB_TOKEN = "ghp_1234567890abcdef1234567890abcdef1234"
DATABASE_PASSWORD = "super_secret_master_password_9999"

# 2. CWE-89: SQL Injection (built across multiple lines)
def get_user_profile(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()

# 3. CWE-78: OS Command Injection (built across multiple lines)
def ping_host(host):
    command = f"ping -c 1 {host}"
    os.system(command)

# 4. CWE-95: Dynamic Code Execution (eval)
def calculate_expression(equation):
    result = eval(equation)
    return result

# 5. CWE-22: Path Traversal
def read_user_file(filename):
    with open(filename, "r") as f:
        return f.read()
