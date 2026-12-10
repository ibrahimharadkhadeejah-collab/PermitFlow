# PermitFlow

PermitFlow is a web based permit application starter built with FastAPI, separate HTML/CSS/JavaScript frontend files, and SQLite.

## Run locally (PowerShell)

1. Use Python 3.10 or newer.
2. If needed, copy `backend/.env.example` to `backend/.env` and set a private admin username, password, and session secret.
3. From the `backend` folder, install packages and start the server:

   ```powershell
   python -m pip install -r requirements.txt
   python -m uvicorn main:app --reload --port 8001
   ```

4. Open <http://127.0.0.1:8001/>. Admin sign-in: <http://127.0.0.1:8001/admin/login>.

## Security and operations

- Applicants create accounts with passwords of at least 12 characters. Passwords are stored as salted PBKDF2 hashes; applicants only see their own permit requests.
- Sign-in is rate limited by account and client address. Five failed attempts trigger a 15 minute cooldown.
- Applicants can request a one-time password reset link, valid for 30 minutes. Reset also invalidates their existing sessions.
- A daily SQLite backup is saved under `backend/backups/` locally. For an off-site backup, configure a private S3 bucket using the `PERMITFLOW_BACKUP_S3_*` and `AWS_*` settings. Local backups are retained for 14 days; remote backups for 30 days by default.
- Permit submission receipts, status updates, and password reset links use SMTP. Configure `PERMITFLOW_SMTP_*` and `PERMITFLOW_FROM_EMAIL`; without SMTP settings, messages are logged as not sent.
- The admin password is configured through `PERMITFLOW_ADMIN_USERNAME` and `PERMITFLOW_ADMIN_PASSWORD`. Keep these values in a private environment file locally and in the hosting provider’s secret settings when deployed.
- Older permits created before applicant accounts were added remain in the admin queue, but are not assigned to a new account.

## Deploy

`render.yaml` defines the Render service, HTTPS cookie settings, persistent application disk, email settings, and optional S3 backup settings. The hosting provider must be configured with an SMTP sender and credentials plus an S3 bucket and credentials before password recovery, email notices, and off-site backups can operate. Keep `backend/.env` out of source control; it is ignored by `.gitignore`.
