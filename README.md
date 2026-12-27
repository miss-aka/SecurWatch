# SecureWatch - File Integrity Monitoring System

Python, Flask, Watchdog, SQLite and SHA-256. Detects created, modified, deleted and moved files in real time.

## Run it
1. Install Python 3.9 or newer.
2. Open a terminal in this folder (the one that contains app.py).
3. (Recommended) Create a virtual environment:
   - Windows: `python -m venv venv` then `venv\Scripts\activate`
   - Mac/Linux: `python3 -m venv venv` then `source venv/bin/activate`
4. `pip install -r requirements.txt`
5. `python app.py`   (or `python run.py` for a production-style server)
6. Open http://127.0.0.1:5000 and sign in with `admin` / `Admin@123`.

## Using it
1. Directories: add a folder path and press Start.
2. Edit, rename, create or delete files in that folder. Alerts appear instantly.
3. Security alerts: Approve (password required) to accept a change as the new baseline, or Dismiss.
4. Reports: choose a report type, Generate, then Download PDF.

## Important
- Keep `database/securewatch.db` and `database/.baseline.key` together. Losing the key makes every baseline record look tampered.
- Change the default password: set `SECUREWATCH_ADMIN_PASSWORD` before the first run.
