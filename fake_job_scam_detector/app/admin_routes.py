"""Admin side of the system (FR11-FR15, FR17). Only users whose session role is 'admin' can open these pages."""
import re
from datetime import datetime, timedelta
from functools import wraps

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for

from .db import get_db
from .security import ADMIN, JOB_SEEKER
from .services import text_utils as tu

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")

TACTICS = ["Asks for money", "Chat-app only", "Free email address", "Fake company", "Overseas job fee",
           "Asks for ID or bank details", "Other"]


def now():
    return datetime.now().isoformat(sep=" ", timespec="seconds")


def admin_required(view):
    """Restriction R3: if the session role is not 'admin' the request is stopped with 403 Forbidden.
    A visitor who is not logged in has no role either, so the same check also blocks them."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("role") != ADMIN:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


# ---------------------------------------------------------------- dashboard: users + advert checks
@admin_bp.route("/")
@admin_required
def dashboard():
    db = get_db()
    level = request.args.get("level", "")
    users = db.query("SELECT user_id, full_name, email, role, created_at FROM users ORDER BY user_id")
    where, args = "", []
    if level in ("Low", "Medium", "High"):
        where, args = "WHERE c.risk_level = ?", [level]
    checks = db.query(
        "SELECT c.check_id, c.advert_text_masked, c.sender_domain, c.link_domain, c.rule_score, c.ml_score, c.final_score, "
        "c.risk_level, c.checked_at, u.full_name, u.email FROM advert_checks c JOIN users u ON u.user_id = c.user_id " + where +
        " ORDER BY c.checked_at DESC, c.check_id DESC LIMIT 200", args)
    week = (datetime.now() - timedelta(days=7)).isoformat(sep=" ", timespec="seconds")
    stats = {
        "users": len(users),
        "pending": db.query("SELECT COUNT(*) AS n FROM scam_reports WHERE status = 'Pending'", one=True)["n"],
        "checks": db.query("SELECT COUNT(*) AS n FROM advert_checks WHERE checked_at >= ?", (week,), one=True)["n"],
        "rules": db.query("SELECT COUNT(*) AS n FROM detection_rules WHERE is_active = 1", one=True)["n"],
    }
    return render_template("admin_dashboard.html", users=users, checks=checks, stats=stats, level=level)


@admin_bp.route("/checks/<int:check_id>")
@admin_required
def check_detail(check_id):
    db = get_db()
    row = db.query("SELECT c.*, u.full_name, u.email FROM advert_checks c JOIN users u ON u.user_id = c.user_id "
                   "WHERE c.check_id = ?", (check_id,), one=True)
    if row is None:
        abort(404)
    hits = db.query("SELECT r.rule_name, h.points_awarded, r.reason FROM check_rule_hits h "
                    "JOIN detection_rules r ON r.rule_id = h.rule_id WHERE h.check_id = ? ORDER BY h.points_awarded DESC", (check_id,))
    return render_template("admin_check_detail.html", c=row, hits=hits)


# ---------------------------------------------------------------- users (FR14)
@admin_bp.route("/users/<int:user_id>/role", methods=["POST"])
@admin_required
def user_role(user_id):
    role = request.form.get("role")
    if role not in (ADMIN, JOB_SEEKER) or user_id == g.user["user_id"]:
        flash("You cannot change your own role.", "danger")
    elif get_db().query("SELECT user_id FROM users WHERE user_id = ?", (user_id,), one=True) is None:
        abort(404)
    else:
        get_db().execute("UPDATE users SET role = ? WHERE user_id = ?", (role, user_id))
        flash("Role updated.", "success")
    return redirect(url_for("admin.dashboard"))


# ---------------------------------------------------------------- report queue and trends (FR11, FR12, FR15)
def get_pending_reports(db):                                                    # 8-10: getPendingReports
    rows = db.query("SELECT report_id, channel, description, reported_at FROM scam_reports WHERE status = 'Pending' "
                    "ORDER BY reported_at ASC LIMIT 50")
    for r in rows:
        r["indicators"] = tu.extract_indicators(r["description"])
    return rows


def update_status(db, report_id, decision, reviewer_id, scam_id):              # 14-15: updateStatus / saveStatus
    db.execute("UPDATE scam_reports SET status = ?, reviewed_by = ?, reviewed_at = ?, scam_id = ? WHERE report_id = ?",
               ("Confirmed" if decision == "confirm" else "Rejected", reviewer_id, now(), scam_id, report_id))


def create_confirmed_scam(db, description, tactic, extra_indicator):          # 16: createConfirmedScam(indicators)
    ind = tu.extract_indicators(description)
    entries = [("email_domain", d) for d in ind["email_domains"]] + [("link_domain", d) for d in ind["link_domains"]]
    extra = (extra_indicator or "").strip().lower()[:200]
    if extra:
        entries.append(("link_domain" if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", extra) else "phrase", extra))
    first = None
    for typ, val in entries:
        sid = db.execute("INSERT INTO confirmed_scams (tactic, indicator_type, indicator_value, confirmed_at) VALUES (?,?,?,?)",
                         (tactic, typ, val, now()))
        first = first or sid
    return first


@admin_bp.route("/reports")
@admin_required
def reports():
    db = get_db()
    month = (datetime.now() - timedelta(days=30)).isoformat(sep=" ", timespec="seconds")
    tactics = db.query("SELECT tactic, COUNT(*) AS n FROM confirmed_scams WHERE confirmed_at >= ? GROUP BY tactic ORDER BY n DESC LIMIT 5", (month,))
    channels = db.query("SELECT channel, COUNT(*) AS n FROM scam_reports WHERE reported_at >= ? GROUP BY channel ORDER BY n DESC", (month,))
    top = max([t["n"] for t in tactics] + [c["n"] for c in channels] + [1])
    return render_template("admin_reports.html", queue=get_pending_reports(db), tactics=tactics, channels=channels,
                           top=top, tactic_options=TACTICS)


@admin_bp.route("/reports/<int:report_id>/decide", methods=["POST"])
@admin_required
def decide(report_id):
    db = get_db()
    rep = db.query("SELECT * FROM scam_reports WHERE report_id = ?", (report_id,), one=True)
    if rep is None or rep["status"] != "Pending":
        abort(404)
    decision = request.form.get("decision")
    if decision not in ("confirm", "reject"):
        abort(400)
    scam_id = None
    if decision == "confirm":                                                   # restriction R4: only when confirmed
        tactic = request.form.get("tactic", "Other")
        scam_id = create_confirmed_scam(db, rep["description"], tactic if tactic in TACTICS else "Other",
                                        request.form.get("indicator_value", ""))
    update_status(db, report_id, decision, g.user["user_id"], scam_id)
    flash("Report #%d %s." % (report_id, "confirmed" if decision == "confirm" else "rejected"), "success")
    return redirect(url_for("admin.reports"))


# ---------------------------------------------------------------- detection rules: add, edit, disable, delete (FR13)
def read_rule_form():
    f = request.form
    data = {"rule_name": f.get("rule_name", "").strip()[:80], "pattern": f.get("pattern", "").strip(),
            "points": f.get("points", type=int), "reason": f.get("reason", "").strip()[:255], "tip": f.get("tip", "").strip()[:255]}
    errors = []
    if not data["rule_name"] or not data["reason"] or not data["tip"]:
        errors.append("Rule name, reason and tip are all required.")
    if data["points"] is None or not 1 <= data["points"] <= 100:
        errors.append("Points must be a whole number from 1 to 100.")
    if not data["pattern"] or len(data["pattern"]) > 500:
        errors.append("Enter a pattern of up to 500 characters.")
    else:
        try:
            re.compile(data["pattern"])
        except re.error as e:
            errors.append("The pattern is not a valid regular expression: %s" % e)
    return data, errors


@admin_bp.route("/rules")
@admin_required
def rules():
    rows = get_db().query("SELECT r.*, (SELECT COUNT(*) FROM check_rule_hits h WHERE h.rule_id = r.rule_id) AS times_used "
                          "FROM detection_rules r ORDER BY r.rule_id")
    return render_template("admin_rules.html", rules=rows)


@admin_bp.route("/rules/new", methods=["GET", "POST"])
@admin_required
def rule_new():
    if request.method == "POST":
        data, errors = read_rule_form()
        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("admin_rule_form.html", rule=data, title="Add detection rule"), 400
        get_db().execute("INSERT INTO detection_rules (created_by, rule_name, pattern, points, reason, tip, is_active) VALUES (?,?,?,?,?,?,1)",
                         (g.user["user_id"], data["rule_name"], data["pattern"], data["points"], data["reason"], data["tip"]))
        flash("Rule added. The next check will use it.", "success")
        return redirect(url_for("admin.rules"))
    return render_template("admin_rule_form.html", rule={}, title="Add detection rule")


@admin_bp.route("/rules/<int:rule_id>/edit", methods=["GET", "POST"])
@admin_required
def rule_edit(rule_id):
    db = get_db()
    rule = db.query("SELECT * FROM detection_rules WHERE rule_id = ?", (rule_id,), one=True)
    if rule is None:
        abort(404)
    if request.method == "POST":
        data, errors = read_rule_form()
        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("admin_rule_form.html", rule=data, title="Edit detection rule"), 400
        db.execute("UPDATE detection_rules SET rule_name=?, pattern=?, points=?, reason=?, tip=? WHERE rule_id=?",
                   (data["rule_name"], data["pattern"], data["points"], data["reason"], data["tip"], rule_id))
        flash("Rule updated.", "success")
        return redirect(url_for("admin.rules"))
    return render_template("admin_rule_form.html", rule=rule, title="Edit detection rule")


@admin_bp.route("/rules/<int:rule_id>/toggle", methods=["POST"])
@admin_required
def rule_toggle(rule_id):
    db = get_db()
    rule = db.query("SELECT is_active FROM detection_rules WHERE rule_id = ?", (rule_id,), one=True)
    if rule is None:
        abort(404)
    db.execute("UPDATE detection_rules SET is_active = ? WHERE rule_id = ?", (0 if rule["is_active"] else 1, rule_id))
    return redirect(url_for("admin.rules"))


@admin_bp.route("/rules/<int:rule_id>/delete", methods=["POST"])
@admin_required
def rule_delete(rule_id):
    db = get_db()
    if db.query("SELECT rule_id FROM detection_rules WHERE rule_id = ?", (rule_id,), one=True) is None:
        abort(404)
    used = db.query("SELECT COUNT(*) AS n FROM check_rule_hits WHERE rule_id = ?", (rule_id,), one=True)["n"]
    if used:
        flash("This rule appears in %d past checks, so it cannot be deleted. Use Disable instead." % used, "warning")
    else:
        db.execute("DELETE FROM detection_rules WHERE rule_id = ?", (rule_id,))
        flash("Rule deleted.", "success")
    return redirect(url_for("admin.rules"))


# ---------------------------------------------------------------- awareness tips (FR17)
@admin_bp.route("/tips", methods=["GET", "POST"])
@admin_required
def tips():
    db = get_db()
    if request.method == "POST":
        title, content = request.form.get("title", "").strip()[:120], request.form.get("content", "").strip()
        if not title or len(content) < 10:
            flash("Enter a title and a tip of at least 10 characters.", "danger")
        else:
            db.execute("INSERT INTO awareness_tips (created_by, title, content, created_at) VALUES (?,?,?,?)",
                       (g.user["user_id"], title, content, now()))
            flash("Tip published.", "success")
        return redirect(url_for("admin.tips"))
    return render_template("admin_tips.html", tips=db.query("SELECT tip_id, title, content, created_at FROM awareness_tips ORDER BY tip_id DESC"))
