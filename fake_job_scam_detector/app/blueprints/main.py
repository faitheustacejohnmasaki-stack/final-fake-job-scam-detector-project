"""Front page for job seekers. Administrators are always sent to the Admin Dashboard."""
from flask import Blueprint, g, redirect, render_template, session, url_for

from ..db import get_db
from ..security import ADMIN, JOB_SEEKER, job_seeker_required

bp = Blueprint("main", __name__)


@bp.route("/")
def home():
    role = session.get("role")
    if role == ADMIN:
        return redirect(url_for("admin.dashboard"))
    if role == JOB_SEEKER:
        return redirect(url_for("main.dashboard"))
    return redirect(url_for("auth.login"))


@bp.route("/dashboard")
@job_seeker_required
def dashboard():
    recent = get_db().query("SELECT check_id, advert_text_masked, risk_level, final_score, checked_at FROM advert_checks "
                            "WHERE user_id = ? ORDER BY checked_at DESC, check_id DESC LIMIT 3", (g.user["user_id"],))
    total = get_db().query("SELECT COUNT(*) AS n FROM advert_checks WHERE user_id = ?", (g.user["user_id"],), one=True)["n"]
    return render_template("user_dashboard.html", recent=recent, total=total)
