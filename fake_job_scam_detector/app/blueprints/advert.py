"""Check an advert, view results and history, read awareness tips (FR3-FR9, FR16).
The function names in run_check follow the messages of the sequence diagram in Figure 4.6."""
from datetime import datetime

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, session, url_for

from ..db import get_db
from ..security import job_seeker_required
from ..services import text_utils as tu

bp = Blueprint("advert", __name__)

EXAMPLES = {
    "scam": "URGENT!! Earn KSH 150,000 weekly from home. No interview needed, you are hired immediately. "
            "Pay a registration fee of KSH 2,000 to start. Contact us on WhatsApp only: 0712 345 678 or apply at jobs.hr2024@gmail.com",
    "borderline": "Customer care agent needed urgently. Diploma required. Salary KSH 35,000. Send your CV to recruit.kenya@gmail.com. "
                  "Interviews will be held next week.",
    "genuine": "Graduate trainee, IT support. Bachelor's degree in IT and one year of experience. Apply through our careers page at "
               "www.acmeafrica.co.ke/careers before 30 November. Shortlisted candidates will be invited for an interview at our Nairobi office.",
}


def get_active_rules(db):                                                       # 5: getActiveRules
    return db.query("SELECT * FROM detection_rules WHERE is_active = 1")


def get_confirmed_scams(db):                                                    # 5: getConfirmedScams
    return db.query("SELECT tactic, indicator_type, indicator_value FROM confirmed_scams")


def save_check(db, masked, sender_dom, link_dom, rule_score, ml_score, final, level, hits):   # 13: saveCheck
    check_id = db.execute(
        "INSERT INTO advert_checks (user_id, advert_text_masked, sender_domain, link_domain, rule_score, ml_score, "
        "final_score, risk_level, checked_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (g.user["user_id"], masked, sender_dom, link_dom, rule_score,
         None if ml_score is None else round(ml_score, 3), final, level, datetime.now().isoformat(sep=" ", timespec="seconds")))
    for h in hits:
        db.execute("INSERT INTO check_rule_hits (check_id, rule_id, points_awarded) VALUES (?,?,?)",
                   (check_id, h["rule_id"], h["points"]))
    return check_id


def run_check(text, sender):
    """AdvertController steps 4-13 of Figure 4.6 (input has already been validated: step 3)."""
    app, db = current_app, get_db()
    text = tu.clean_text(text)                                                  # 4: cleanText
    ind = tu.extract_indicators(text, sender)                                   # 4: extractIndicators
    rules, confirmed = get_active_rules(db), get_confirmed_scams(db)            # 5-6
    rule_score, hits, extra = app.extensions["rule_engine"].score_advert(text, rules, ind, confirmed, sender)   # 7-8
    ml_score = app.extensions["ml"].predict(text)                               # 9-10
    final, level = app.extensions["rater"].combine_scores(rule_score, ml_score)   # 11-12
    sender_dom = tu.domain_of_email(sender) or (ind["email_domains"][0] if ind["email_domains"] else None)
    link_dom = ind["link_domains"][0] if ind["link_domains"] else None
    check_id = save_check(db, tu.mask_text(text), sender_dom, link_dom, rule_score, ml_score, final, level, hits)   # 13-14
    return check_id, {"final": final, "level": level, "reasons": hits + extra}


@bp.route("/check", methods=["GET", "POST"])
@job_seeker_required
def check():
    if request.method == "POST":                                                # 2: submitCheck(text, sender)
        text = request.form.get("advert", "")
        sender = request.form.get("sender", "").strip()[:200]
        err = tu.validate_input(text, current_app.config["MIN_ADVERT_CHARS"], current_app.config["MAX_ADVERT_CHARS"])   # 3
        if err:
            flash(err, "danger")                                                # 17: showError
            return render_template("check.html", examples=EXAMPLES, advert=text, sender=sender), 400
        check_id, result = run_check(text, sender)
        session["last_result"] = {"check_id": check_id, **result}
        return redirect(url_for("advert.result", check_id=check_id))           # 15: showResult
    return render_template("check.html", examples=EXAMPLES, advert="", sender="")


def _own_check(check_id):
    row = get_db().query("SELECT * FROM advert_checks WHERE check_id = ? AND user_id = ?", (check_id, g.user["user_id"]), one=True)
    if row is None:
        abort(404)                                                              # restriction R3: own checks only
    return row


@bp.route("/result/<int:check_id>")
@job_seeker_required
def result(check_id):
    row = _own_check(check_id)
    cached = session.get("last_result")
    if cached and cached["check_id"] == check_id:
        reasons = cached["reasons"]
    else:
        reasons = get_db().query(
            "SELECT r.rule_name, h.points_awarded AS points, r.reason, r.tip FROM check_rule_hits h "
            "JOIN detection_rules r ON r.rule_id = h.rule_id WHERE h.check_id = ?", (check_id,))
    return render_template("result.html", check=row, reasons=sorted(reasons, key=lambda r: -r["points"]))


@bp.route("/history")
@job_seeker_required
def history():
    page = max(request.args.get("page", 1, type=int), 1)
    per, db = 10, get_db()
    total = db.query("SELECT COUNT(*) AS n FROM advert_checks WHERE user_id = ?", (g.user["user_id"],), one=True)["n"]
    rows = db.query("SELECT check_id, advert_text_masked, risk_level, final_score, checked_at FROM advert_checks "
                    "WHERE user_id = ? ORDER BY checked_at DESC, check_id DESC LIMIT ? OFFSET ?",
                    (g.user["user_id"], per, (page - 1) * per))
    return render_template("history.html", rows=rows, page=page, pages=max((total + per - 1) // per, 1))


@bp.route("/tips")
@job_seeker_required
def tips():
    rows = get_db().query("SELECT title, content, created_at FROM awareness_tips ORDER BY created_at DESC, tip_id DESC")
    return render_template("tips.html", tips=rows)
