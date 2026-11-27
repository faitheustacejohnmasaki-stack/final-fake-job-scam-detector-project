"""Session helpers, role checks, CSRF protection and a login throttle (NFR3).
Authentication uses the standard Flask session: session["user_id"] and session["role"]."""
import secrets
import time
from functools import wraps

from flask import abort, flash, g, redirect, request, session, url_for

from .db import get_db

ADMIN = "admin"
JOB_SEEKER = "job_seeker"

_fails = {}      # (email, ip) -> [timestamps]; in memory is enough for a single server


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
            abort(400, "Invalid or missing security token. Reload the page and try again.")


def load_user():
    """Runs before every request: finds the logged-in user from session["user_id"]."""
    g.user = None
    uid = session.get("user_id")
    if uid:
        user = get_db().query("SELECT user_id, full_name, email, role FROM users WHERE user_id = ?", (uid,), one=True)
        if user is None:
            session.clear()
        else:
            session["role"] = user["role"]          # keep the session role in step with the database
            g.user = user


def login_required(view):
    @wraps(view)
    def wrapped(*a, **k):
        if not session.get("user_id"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("auth.login"))
        return view(*a, **k)
    return wrapped


def job_seeker_required(view):
    """User pages (check advert, history, report, tips). An administrator is sent to the admin dashboard."""
    @wraps(view)
    @login_required
    def wrapped(*a, **k):
        if session.get("role") == ADMIN:
            return redirect(url_for("admin.dashboard"))
        if session.get("role") != JOB_SEEKER:
            abort(403)
        return view(*a, **k)
    return wrapped


def throttled(email, ip, max_fails, window):
    now = time.time()
    recent = [t for t in _fails.get((email, ip), []) if now - t < window]
    _fails[(email, ip)] = recent
    return len(recent) >= max_fails


def record_fail(email, ip):
    _fails.setdefault((email, ip), []).append(time.time())


def clear_fails(email, ip):
    _fails.pop((email, ip), None)
