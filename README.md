# final-fake-job-scam-detector-project
# Fake Job Scam Detector

A web application built with Python, Flask, and SQLite to help students detect fake job adverts.

## How to access and run the project:
1. Install requirements: `pip install -r requirements.txt`
2. Create database tables: `python -m flask --app run init-db`
3. Create Admin account: `python -m flask --app run create-admin`
4. Start the server: `python run.py`
5. Open the site at `http://127.0.0.1:5000`

* **Admin Login:** Use the email/password you created in step 3.
* **User Login:** Click "Create an account" on the website to register as a job seeker.

The database tables are fully defined in the `schema.sql` file. 
