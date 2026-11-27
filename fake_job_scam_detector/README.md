# Fake Job Scam Detector

Web application for "A Web Application Fake Job Scam Detector for Students and Graduates".
Python, Flask and SQLite (`dev.db`). Authentication uses the standard Flask `session`
(`session["user_id"]`, `session["role"]`); no `flask_login`.

## Run it (Windows, VS Code terminal)

```
python -m venv venv
venv\Scripts\activate                       (Mac/Linux: source venv/bin/activate)
pip install -r requirements.txt
python -m flask --app run init-db           creates dev.db, all tables and the starter detection rules
python -m flask --app run create-admin      asks for the admin name, email and password
python train_model.py --demo                OPTIONAL: quick demo model (see "Machine learning" below)
python run.py
```
Open http://127.0.0.1:5000.

* Register on the login page to create a **job_seeker** account.
* Log in with the admin account you created to reach the **Admin Dashboard**.
* The first time, an administrator is always created with `create-admin`; nobody can make themselves admin by registering.

## Who sees what

| Role in `session["role"]` | After login | Can open | Cannot open |
|---|---|---|---|
| `job_seeker` | `/dashboard` (front page) | Home, Check advert, History, Report, Awareness tips | Any `/admin/...` URL: 403 Forbidden |
| `admin` | `/admin/` (Admin Dashboard) | Dashboard (all users + all advert checks), Report queue and trends, Detection rules, Awareness tips | The job seeker pages: sent back to `/admin/` |

`@admin_required` is defined in `app/admin_routes.py` and aborts with 403 unless `session.get("role") == "admin"`.
`@job_seeker_required` (in `app/security.py`) protects the user pages.

## Folder map (matches the Chapter 4 diagrams)

| Design item | File |
|---|---|
| Pages (boundary objects) | `app/templates/` |
| Controllers (control objects) | `app/blueprints/auth.py`, `advert.py`, `report.py`, `main.py`, `app/admin_routes.py` |
| Rule Engine, ML Classifier, Risk Rater | `app/services/rule_engine.py`, `ml_classifier.py`, `risk_rater.py` |
| Security module (session roles, CSRF, throttle) | `app/security.py` |
| Database schema | `schema.sql` (7 tables; `users.role` is `job_seeker` or `admin`) |
| Starter detection rules and tips | `app/seed.py` |
| Model training | `train_model.py` |
| Tests | `tests/test_app.py` (19 tests) |

The check-advert code in `app/blueprints/advert.py` follows the messages of the sequence diagram
(submitCheck, validateInput, cleanText, extractIndicators, getActiveRules, getConfirmedScams, scoreAdvert,
predict, combineScores, saveCheck). The report and review code follows the report sequence diagram
(saveReport, getPendingReports, updateStatus, createConfirmedScam).

## Machine learning (EMSCAD)

1. Download `fake_job_postings.csv` (EMSCAD, Kaggle "Real or Fake Job Posting Prediction") into `data/`.
2. `python train_model.py --csv data/fake_job_postings.csv` prints precision, recall and F1 and saves `models/scam_model.joblib`.
3. `python train_model.py --demo` trains on 12 built-in examples only so you can see the pipeline work. Do not quote its results.

Without a model file the system still works: the final score is the rule score alone.
Final score = 0.6 x rule score + 0.4 x (ML probability x 100). Below 25 is Low, 25 to 54 Medium, 55 or more High (`config.py`).

## Tests

`pip install pytest` then `pytest`. They check, among other things: login redirects by role, 403 for anonymous users and
job seekers on every admin URL, admins redirected away from user pages, masking of emails and phone numbers,
hashed passwords, CSRF, and the report to confirmed-scam flow.

## Before using it outside your laptop

Set a long random `SECRET_KEY` in `.env`, set `SESSION_COOKIE_SECURE=1`, serve over HTTPS and never run with `debug=True`.
