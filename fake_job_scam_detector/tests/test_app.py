import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(__file__))
sys.path.insert(0, ROOT)
from datetime import datetime                            # noqa: E402

from werkzeug.security import generate_password_hash     # noqa: E402

from app import create_app                               # noqa: E402
from app.db import get_db, init_db                       # noqa: E402

SCAM = ("URGENT!! Earn KSH 150,000 weekly from home. No interview needed. Pay a registration fee of KSH 2,000. "
        "WhatsApp only 0712 345 678, apply at jobs.hr2024@gmail.com")
GOOD = ("Graduate trainee IT support. Bachelor's degree and one year of experience. Apply on www.acmeafrica.co.ke/careers. "
        "Shortlisted candidates will be invited to an interview.")


@pytest.fixture()
def client(tmp_path):
    app = create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "t.db"), "MODEL_PATH": str(tmp_path / "none.joblib")})
    with app.app_context():
        init_db()
        get_db().execute("INSERT INTO users (full_name,email,password_hash,role,created_at) VALUES (?,?,?,'admin',?)",
                         ("Admin One", "admin@x.com", generate_password_hash("adminpass1"), datetime.now().isoformat()))
    return app.test_client()


def token(c, url="/login"):
    return re.search(r'name="csrf_token" value="([^"]+)"', c.get(url).get_data(as_text=True)).group(1)


def post(c, url, data, page="/login"):
    data = dict(data)
    data["csrf_token"] = token(c, page)
    return c.post(url, data=data)


def new_client(c):
    return c.application.test_client()


def seeker(c, email="js@x.com"):
    cl = new_client(c)
    post(cl, "/register", {"full_name": "Jane Seeker", "email": email, "password": "password1"})
    r = post(cl, "/login", {"email": email, "password": "password1"})
    return cl, r


def admin(c):
    cl = new_client(c)
    r = post(cl, "/login", {"email": "admin@x.com", "password": "adminpass1"})
    return cl, r


ADMIN_URLS = ["/admin/", "/admin/reports", "/admin/rules", "/admin/rules/new", "/admin/tips", "/admin/checks/1"]


# ------------------------------------------------------------- unified login redirects by session role
def test_admin_login_goes_to_admin_dashboard(client):
    cl, r = admin(client)
    assert r.status_code == 302 and r.headers["Location"].endswith("/admin/")
    with cl.session_transaction() as s:
        assert s["role"] == "admin" and s["user_id"]


def test_job_seeker_login_goes_to_user_dashboard(client):
    cl, r = seeker(client)
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    with cl.session_transaction() as s:
        assert s["role"] == "job_seeker"
    assert b"Welcome, Jane" in cl.get("/dashboard").data


def test_wrong_login_is_generic(client):
    seeker(client)
    c2 = new_client(client)
    r1 = post(c2, "/login", {"email": "js@x.com", "password": "wrong"})
    r2 = post(c2, "/login", {"email": "nobody@x.com", "password": "wrong"})
    assert r1.status_code == r2.status_code == 401
    assert b"Wrong email or password" in r1.data and b"Wrong email or password" in r2.data     # R6


# ------------------------------------------------------------- strict access control
def test_anonymous_cannot_open_admin_pages(client):
    cl = new_client(client)
    for u in ADMIN_URLS:
        assert cl.get(u).status_code == 403, u


def test_job_seeker_cannot_open_admin_by_typing_url(client):
    cl, _ = seeker(client)
    for u in ADMIN_URLS:
        assert cl.get(u).status_code == 403, u
    for u in ("/admin/reports/1/decide", "/admin/rules/1/delete", "/admin/rules/1/toggle", "/admin/users/1/role"):
        assert post(cl, u, {"decision": "confirm"}, "/dashboard").status_code == 403, u


def test_admin_cannot_use_user_pages(client):
    cl, _ = admin(client)
    for u in ("/dashboard", "/check", "/history", "/report", "/tips"):
        r = cl.get(u)
        assert r.status_code == 302 and r.headers["Location"].endswith("/admin/"), u
    page = cl.get("/admin/").get_data(as_text=True)
    assert "Check advert</a>" not in page and "/check" not in page


def test_user_pages_need_login(client):
    cl = new_client(client)
    for u in ("/dashboard", "/check", "/history", "/report"):
        assert cl.get(u).status_code == 302 and "/login" in cl.get(u).headers["Location"], u


def test_csrf_blocks_post_without_token(client):
    assert client.post("/login", data={"email": "a@b.com", "password": "x"}).status_code == 400


# ------------------------------------------------------------- admin dashboard content
def test_admin_dashboard_lists_users_and_advert_checks(client):
    js, _ = seeker(client)
    post(js, "/check", {"advert": SCAM, "sender": ""}, "/check")
    cl, _ = admin(client)
    page = cl.get("/admin/").get_data(as_text=True)
    assert "Jane Seeker" in page and "js@x.com" in page and "admin@x.com" in page
    assert "URGENT!! Earn KSH" in page and "High" in page
    assert "URGENT!! Earn KSH" not in cl.get("/admin/?level=Low").get_data(as_text=True)
    assert cl.get("/admin/checks/1").status_code == 200


def test_admin_can_change_role_but_not_own(client):
    seeker(client)
    cl, _ = admin(client)
    post(cl, "/admin/users/2/role", {"role": "admin"}, "/admin/")
    with client.application.app_context():
        assert get_db().query("SELECT role FROM users WHERE user_id=2", one=True)["role"] == "admin"
    post(cl, "/admin/users/1/role", {"role": "job_seeker"}, "/admin/")
    with client.application.app_context():
        assert get_db().query("SELECT role FROM users WHERE user_id=1", one=True)["role"] == "admin"


# ------------------------------------------------------------- job seeker features
def test_register_rules(client):
    seeker(client)
    c2 = new_client(client)
    assert post(c2, "/register", {"full_name": "X Y", "email": "js@x.com", "password": "password1"}).status_code == 400
    assert post(c2, "/register", {"full_name": "X Y", "email": "n@x.com", "password": "short"}).status_code == 400
    with client.application.app_context():
        h = get_db().query("SELECT password_hash FROM users WHERE email='js@x.com'", one=True)["password_hash"]
        assert "password1" not in h                                                                       # R7


def test_scam_high_risk_and_masked(client):
    cl, _ = seeker(client)
    r = post(cl, "/check", {"advert": SCAM, "sender": ""}, "/check")
    page = cl.get(r.headers["Location"]).get_data(as_text=True)
    assert "HIGH RISK" in page and "Asks for money" in page
    with client.application.app_context():
        row = get_db().query("SELECT * FROM advert_checks", one=True)
        assert "0712" not in row["advert_text_masked"] and "jobs.hr2024@gmail.com" not in row["advert_text_masked"]   # R8
        assert get_db().query("SELECT COUNT(*) AS n FROM check_rule_hits", one=True)["n"] >= 3


def test_genuine_low_and_short_rejected(client):
    cl, _ = seeker(client)
    r = post(cl, "/check", {"advert": GOOD, "sender": "hr@acmeafrica.co.ke"}, "/check")
    assert "LOW RISK" in cl.get(r.headers["Location"]).get_data(as_text=True)
    assert post(cl, "/check", {"advert": "hi", "sender": ""}, "/check").status_code == 400                # R1


def test_cannot_view_other_users_check(client):
    a, _ = seeker(client)
    r = post(a, "/check", {"advert": SCAM, "sender": ""}, "/check")
    b, _ = seeker(client, "two@x.com")
    assert b.get(r.headers["Location"]).status_code == 404                                              # R3


def test_report_confirm_flow_improves_later_checks(client):
    js, _ = seeker(client)
    post(js, "/report", {"description": "Fee asked for a job via fastjobs-kenya.com, contact hr@fastjobs-kenya.com", "channel": "WhatsApp"}, "/report")
    cl, _ = admin(client)
    assert b"fastjobs-kenya.com" in cl.get("/admin/reports").data
    post(cl, "/admin/reports/1/decide", {"decision": "confirm", "tactic": "Asks for money"}, "/admin/reports")
    with client.application.app_context():
        assert get_db().query("SELECT status FROM scam_reports", one=True)["status"] == "Confirmed"
    r = post(js, "/check", {"advert": "Great role, please send your CV to hr@fastjobs-kenya.com for consideration this week.", "sender": ""}, "/check")
    assert b"Matches a confirmed scam" in js.get(r.headers["Location"]).data


def test_rejected_report_creates_no_confirmed_scam(client):                                             # R4
    js, _ = seeker(client)
    post(js, "/report", {"description": "Something about spam@bad-domain.com maybe", "channel": "Email"}, "/report")
    cl, _ = admin(client)
    post(cl, "/admin/reports/1/decide", {"decision": "reject"}, "/admin/reports")
    with client.application.app_context():
        assert get_db().query("SELECT COUNT(*) AS n FROM confirmed_scams", one=True)["n"] == 0


def test_rule_management(client):
    cl, _ = admin(client)
    assert post(cl, "/admin/rules/new", {"rule_name": "x", "pattern": "([", "points": "10", "reason": "r", "tip": "t"}, "/admin/rules/new").status_code == 400
    assert post(cl, "/admin/rules/new", {"rule_name": "Crypto", "pattern": "bitcoin", "points": "30", "reason": "r", "tip": "t"}, "/admin/rules/new").status_code == 302
    with client.application.app_context():
        rid = get_db().query("SELECT rule_id FROM detection_rules WHERE rule_name='Crypto'", one=True)["rule_id"]
    post(cl, "/admin/rules/%d/edit" % rid, {"rule_name": "Crypto2", "pattern": "btc", "points": "35", "reason": "r", "tip": "t"}, "/admin/rules")
    post(cl, "/admin/rules/%d/delete" % rid, {}, "/admin/rules")
    with client.application.app_context():
        assert get_db().query("SELECT COUNT(*) AS n FROM detection_rules WHERE rule_id=?", (rid,), one=True)["n"] == 0
    # a rule that appears in past checks cannot be deleted, only disabled
    js, _ = seeker(client)
    post(js, "/check", {"advert": SCAM, "sender": ""}, "/check")
    post(cl, "/admin/rules/1/delete", {}, "/admin/rules")
    with client.application.app_context():
        assert get_db().query("SELECT COUNT(*) AS n FROM detection_rules WHERE rule_id=1", one=True)["n"] == 1


def test_ml_model_used_when_installed(tmp_path):
    out = str(tmp_path / "m.joblib")
    subprocess.run([sys.executable, "train_model.py", "--demo", "--out", out], cwd=ROOT, check=True, capture_output=True)
    app = create_app({"TESTING": True, "DATABASE_PATH": str(tmp_path / "t2.db"), "MODEL_PATH": out})
    assert app.extensions["ml"].available
    assert app.extensions["ml"].predict(SCAM) > app.extensions["ml"].predict(GOOD)


def test_no_flask_login_anywhere():
    for base, _d, files in os.walk(ROOT):
        for f in files:
            if f.endswith((".py", ".txt", ".html")) and f != "test_app.py" and "venv" not in base:
                assert "flask_login" not in open(os.path.join(base, f), encoding="utf8").read().lower().replace("-", "_"), f
