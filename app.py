import json
import os
import queue

from flask import (Flask, Response, abort, jsonify, redirect, render_template, request, send_from_directory,
                   session, stream_with_context)

import config
from core.baseline import create_baseline, delete_baseline, sync_file_to_baseline
from core.change_detector import detect_changes, run_scan
from core.monitor import monitor_manager
from database.db import db, init_db, now
from services import alert_service, event_bus, report_service
from services.auth_service import change_password, confirm_password, verify_user

app = Flask(__name__)
app.config.update(SECRET_KEY=config.SECRET_KEY, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
PAGES = {"dashboard", "files", "directories", "alerts", "history", "reports"}

init_db()


def get_directory(dir_id):
    with db() as conn:
        row = conn.execute("SELECT * FROM monitored_directories WHERE id = ?", (dir_id,)).fetchone()
    return dict(row) if row else None


def set_status(dir_id, status):
    with db() as conn:
        conn.execute("UPDATE monitored_directories SET status = ? WHERE id = ?", (status, dir_id))


def restore_monitors():
    """Resume monitoring for directories that were running before a restart."""
    with db() as conn:
        rows = conn.execute("SELECT id, path FROM monitored_directories WHERE status = 'Running'").fetchall()
    for r in rows:
        if os.path.isdir(r["path"]):
            monitor_manager.start(r["id"], r["path"])
        else:
            set_status(r["id"], "Stopped")


# ---------- Authentication ----------
OPEN_ENDPOINTS = {"login_page", "do_login", "static"}


@app.before_request
def require_login():
    if request.endpoint in OPEN_ENDPOINTS or session.get("user"):
        return None
    if request.path.startswith("/api/"):
        return jsonify(error="Login required."), 401
    return redirect("/login.html")


@app.get("/login.html")
def login_page():
    return render_template("login.html")


@app.post("/login")
def do_login():
    user = verify_user(request.form.get("username", "").strip(), request.form.get("password", ""))
    if not user:
        return render_template("login.html", error="Incorrect username or password."), 401
    session.clear()
    session["user"] = user["username"]
    return redirect("/dashboard.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login.html")


@app.get("/api/me")
def me():
    return jsonify(username=session["user"])


@app.post("/api/change-password")
def change_pw():
    d = request.get_json(silent=True) or {}
    if not change_password(session["user"], d.get("old_password"), d.get("new_password")):
        return jsonify(error="Check your current password. The new one needs at least 8 characters."), 400
    return jsonify(changed=True)


# ---------- Pages ----------
@app.route("/")
def index():
    return redirect("/login.html")


@app.route("/<page>.html")
def page(page):
    if page not in PAGES:
        abort(404)
    return render_template(f"{page}.html")


# ---------- Directories ----------
@app.get("/api/directories")
def list_directories():
    with db() as conn:
        rows = conn.execute(
            "SELECT d.*, (SELECT COUNT(*) FROM file_baseline b WHERE b.directory_id = d.id) AS file_count "
            "FROM monitored_directories d ORDER BY d.id"
        ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.post("/api/directories")
def add_directory():
    path = ((request.get_json(silent=True) or {}).get("path") or "").strip()
    if not path:
        return jsonify(error="Enter a folder path."), 400
    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.isdir(path):
        return jsonify(error="That folder does not exist."), 400
    with db() as conn:
        if conn.execute("SELECT 1 FROM monitored_directories WHERE path = ?", (path,)).fetchone():
            return jsonify(error="That directory is already added."), 409
        cur = conn.execute("INSERT INTO monitored_directories (path, status, added_at) VALUES (?, 'Stopped', ?)",
                           (path, now()))
        dir_id = cur.lastrowid
    files = create_baseline(dir_id, path, session["user"])  # trusted original fingerprints
    return jsonify(id=dir_id, path=path, files=files), 201


@app.post("/api/directories/<int:dir_id>/start")
def start_monitoring(dir_id):
    d = get_directory(dir_id) or abort(404)
    if not os.path.isdir(d["path"]):
        return jsonify(error="Folder no longer exists."), 400
    monitor_manager.start(dir_id, d["path"])
    set_status(dir_id, "Running")
    return jsonify(status="Running")


@app.post("/api/directories/<int:dir_id>/stop")
def stop_monitoring(dir_id):
    get_directory(dir_id) or abort(404)
    monitor_manager.stop(dir_id)
    set_status(dir_id, "Stopped")
    return jsonify(status="Stopped")


@app.delete("/api/directories/<int:dir_id>")
def remove_directory(dir_id):
    get_directory(dir_id) or abort(404)
    monitor_manager.stop(dir_id)
    delete_baseline(dir_id)
    with db() as conn:
        conn.execute("DELETE FROM monitored_directories WHERE id = ?", (dir_id,))
    return jsonify(removed=True)


@app.post("/api/directories/<int:dir_id>/scan")
def scan_directory_now(dir_id):
    d = get_directory(dir_id) or abort(404)
    return jsonify(run_scan(dir_id, d["path"], "Manual"))


@app.post("/api/directories/<int:dir_id>/baseline")
def reset_baseline(dir_id):
    """Accept the current state of a directory as the new trusted baseline."""
    d = get_directory(dir_id) or abort(404)
    return jsonify(files=create_baseline(dir_id, d["path"], session["user"]))


# ---------- Files, alerts, history, dashboard ----------
@app.get("/api/files")
def list_files():
    q = (request.args.get("q") or "").lower()
    status = request.args.get("status") or ""
    with db() as conn:
        dirs = [dict(r) for r in conn.execute("SELECT id, path FROM monitored_directories").fetchall()]
    out = []
    for d in dirs:
        if not os.path.isdir(d["path"]):
            continue
        result = detect_changes(d["id"], d["path"])
        for key, label in (("unchanged", "Unchanged"), ("modified", "Modified"),
                           ("deleted", "Deleted"), ("created", "Created"), ("tampered", "Tampered"), ("moved", "Moved")):
            for c in result[key]:
                out.append({"file_name": os.path.basename(c["new_path"] or c["file_path"]),
                            "file_path": c["file_path"] + (" → " + c["new_path"] if c["new_path"] else ""),
                            "sha256": c["current_hash"] or c["previous_hash"], "status": label,
                            "directory_id": d["id"]})
    if status:
        out = [f for f in out if f["status"] == status]
    if q:
        out = [f for f in out if q in f["file_path"].lower() or q in (f["sha256"] or "")]
    return jsonify(out)


# ---------- Review events (baseline approval) ----------
@app.post("/api/events/<int:event_id>/approve")
def approve_event(event_id):
    """Admin accepts a change: the file's CURRENT state becomes its new trusted baseline."""
    user = session["user"]
    if not confirm_password(user, (request.get_json(silent=True) or {}).get("password")):
        return jsonify(error="Password is incorrect."), 403
    ev = alert_service.get_event(event_id) or abort(404)
    if ev["review_status"] != "Pending":
        return jsonify(error="This event was already reviewed."), 409
    get_directory(ev["directory_id"]) or abort(404)
    sync_file_to_baseline(ev["directory_id"], ev["file_path"], user)
    if ev.get("new_path"):  # a Moved event: the new location becomes trusted too
        sync_file_to_baseline(ev["directory_id"], ev["new_path"], user)
    alert_service.mark_reviewed(event_id, "Approved", user, same_file=True)
    event_bus.publish({"type": "review"})
    return jsonify(status="Approved")


@app.post("/api/events/<int:event_id>/dismiss")
def dismiss_event(event_id):
    """Admin acknowledges an event WITHOUT changing the baseline."""
    ev = alert_service.get_event(event_id) or abort(404)
    if ev["review_status"] != "Pending":
        return jsonify(error="This event was already reviewed."), 409
    alert_service.mark_reviewed(event_id, "Dismissed", session["user"])
    event_bus.publish({"type": "review"})
    return jsonify(status="Dismissed")


# ---------- Reports ----------
@app.get("/api/reports")
def list_reports():
    return jsonify(report_service.list_reports())


@app.post("/api/reports")
def create_report():
    d = request.get_json(silent=True) or {}
    try:
        report = report_service.generate_report(d.get("type"), d.get("from") or None, d.get("to") or None,
                                                session["user"])
    except ValueError as e:
        return jsonify(error=str(e)), 400
    return jsonify(report), 201


@app.get("/api/reports/<int:report_id>/download")
def download_report(report_id):
    report = report_service.get_report(report_id) or abort(404)
    return send_from_directory(config.REPORTS_DIR, report["file_name"], as_attachment=True,
                               download_name=report["file_name"])


@app.get("/api/stream")
def stream():
    """Server-Sent Events: the browser keeps this open and is told the moment an event is recorded."""
    q = event_bus.subscribe()

    def generate():
        try:
            yield "retry: 3000\n\n"
            while True:
                try:
                    yield f"data: {json.dumps(q.get(timeout=15))}\n\n"
                except queue.Empty:
                    yield ": keepalive\n\n"
        finally:
            event_bus.unsubscribe(q)

    return Response(stream_with_context(generate()), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/alerts")
def list_alerts():
    return jsonify(alert_service.get_alerts(request.args.get("severity"), request.args.get("q"), request.args.get("review")))


@app.get("/api/scans")
def list_scans():
    with db() as conn:
        rows = conn.execute("SELECT s.*, d.path FROM scans s LEFT JOIN monitored_directories d ON d.id = s.directory_id "
                            "ORDER BY s.id DESC LIMIT 200").fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/api/dashboard")
def dashboard_data():
    return jsonify(stats=alert_service.get_stats(),
                   recent_alerts=alert_service.get_alerts(limit=5),
                   activity=alert_service.get_activity())


if __name__ == "__main__":
    restore_monitors()
    app.run(host="127.0.0.1", port=5000, debug=True, use_reloader=False)
