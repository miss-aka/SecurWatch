"""Production-style launcher (no development-server warning). Use: python run.py"""
from waitress import serve

from app import app, restore_monitors

if __name__ == "__main__":
    restore_monitors()
    print("SecureWatch running on http://127.0.0.1:5000")
    # Each open browser tab keeps one live-update connection, so allow plenty of threads.
    serve(app, host="127.0.0.1", port=5000, threads=16)
