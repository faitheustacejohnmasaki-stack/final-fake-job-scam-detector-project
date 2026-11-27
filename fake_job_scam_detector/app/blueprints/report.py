"""Report a suspicious advert (FR10). Figure 4.7, messages 1-6."""
from datetime import datetime

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from ..db import get_db
from ..security import job_seeker_required

bp = Blueprint("report", __name__)
CHANNELS = ["WhatsApp", "Telegram", "Email", "Social media", "Website", "Other"]


def save_report(db, user_id, description, channel):                            # 3: saveReport(status = Pending)
    return db.execute("INSERT INTO scam_reports (user_id, description, channel, status, reported_at) VALUES (?,?,?,'Pending',?)",
                      (user_id, description, channel, datetime.now().isoformat(sep=" ", timespec="seconds")))


@bp.route("/report", methods=["GET", "POST"])
@job_seeker_required
def report():
    prefill = ""
    cid = request.args.get("check_id", type=int)
    if cid:        # "Report this advert" on the result page pre-fills the masked advert text
        row = get_db().query("SELECT advert_text_masked FROM advert_checks WHERE check_id = ? AND user_id = ?",
                             (cid, g.user["user_id"]), one=True)
        prefill = row["advert_text_masked"] if row else ""
    if request.method == "POST":                                                # 2: submitReport(description, channel)
        desc = request.form.get("description", "").strip()
        channel = request.form.get("channel", "")
        if len(desc) < 10 or len(desc) > 3000 or channel not in CHANNELS:
            flash("Describe what happened (at least 10 characters) and choose where you saw it.", "danger")
            return render_template("report.html", channels=CHANNELS, desc=desc, channel=channel), 400
        save_report(get_db(), g.user["user_id"], desc, channel)
        flash("Thank you. Your report was sent to the administrators for review.", "success")   # 5: showConfirmation
        return redirect(url_for("main.dashboard"))
    return render_template("report.html", channels=CHANNELS, desc=prefill, channel="")
