import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "database", "securewatch.db")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
KEY_FILE = os.path.join(BASE_DIR, "database", ".baseline.key")  # HMAC key, keep OUTSIDE the DB
SECRET_KEY = os.environ.get("SECRET_KEY", "change-this-secret")

# Folders and files that are never scanned or monitored
IGNORED_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
IGNORED_EXTENSIONS = {".tmp", ".swp", ".pyc", ".part"}

# Used to decide alert severity
SENSITIVE_KEYWORDS = ("config", "passwd", "shadow", ".env", "users", "secret",
                      "admin", "password", "credential", "key", "token")
EXECUTABLE_EXTENSIONS = {".py", ".sh", ".exe", ".bat", ".cmd", ".ps1", ".php", ".js"}
