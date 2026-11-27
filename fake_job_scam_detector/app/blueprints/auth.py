"""Register, log in and log out (FR1, FR2). One login page for everyone; the role decides where you go."""
import re
from datetime import datetime

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from ..db import get_db
from ..security import ADMIN, JOB_SEEKER, clear_fails, record_fail, throttled

bp = Blueprint("auth", __name__)
EMAIL_OK = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# hash of a throw-away password so that a login for an unknown email takes the same time
DUMMY_HASH = generate_password_hash("not-a-real-password")


def now():
    return datetime.now().isoformat(sep=" ", timespec="seconds")


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        errors = []
        if not 2 <= len(name) <= 100:
            errors.append("Enter your full name.")
        if not EMAIL_OK.match(email) or len(email) > 120:
            errors.append("Enter a valid email address.")
        if len(pw) < 8:
            errors.append("The password must have at least 8 characters.")
        db = get_db()
        if not errors and db.query("SELECT user_id FROM users WHERE email = ?", (email,), one=True):
            errors.append("That email address is already registered.")            # restriction R1
        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("login.html", form=request.form), 400
        # everyone who registers here is a job seeker; administrators are created by the system owner
        db.execute("INSERT INTO users (full_name, email, password_hash, role, created_at) VALUES (?,?,?,'job_seeker',?)",
                   (name, email, generate_password_hash(pw), now()))
        flash("Account created. Please log in.", "success")
        return redirect(url_for("auth.login"))
    return render_template("login.html", form={})


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        ip = request.remote_addr or "?"
        cfg = current_app.config
        if throttled(email, ip, cfg["LOGIN_MAX_FAILS"], cfg["LOGIN_LOCK_SECONDS"]):
            flash("Too many failed attempts. Please wait a few minutes and try again.", "danger")
            return render_template("login.html", form=request.form), 429
        user = get_db().query("SELECT * FROM users WHERE email = ?", (email,), one=True)
        ok = check_password_hash(user["password_hash"] if user else DUMMY_HASH, pw) and user is not None
        if not ok:
            record_fail(email, ip)
            flash("Wrong email or password.", "danger")                        # restriction R6: one message
            return render_template("login.html", form=request.form), 401
        clear_fails(email, ip)
        session.clear()
        session["user_id"] = user["user_id"]
        session["role"] = user["role"]
        # one login page: the role stored in the session decides the destination
        if session["role"] == ADMIN:
            return redirect(url_for("admin.dashboard"))
        if session["role"] == JOB_SEEKER:
            return redirect(url_for("main.dashboard"))
        session.clear()
        abort(403)
    if session.get("user_id"):
        return redirect(url_for("main.home"))
    return render_template("login.html", form={})


@bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))
