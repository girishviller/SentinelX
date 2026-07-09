# SentinelX Intrusion Detection System

SentinelX is a major-project starter for a cloud-ready intrusion detection system. It includes a React frontend, Python Flask backend, MySQL database schema, sample detection logic, and AWS deployment notes.

## Tech Stack

- Frontend: React.js with Vite
- Backend: Python Flask REST API
- Database: MySQL
- Cloud: AWS EC2, RDS MySQL, S3/CloudFront optional

## Project Structure

```text
Sentinelx/
  backend/
    app/
      __init__.py
      config.py
      db.py
      detection.py
      routes.py
    schema.sql
    seed.sql
    requirements.txt
    run.py
    .env.example
  frontend/
    index.html
    package.json
    vite.config.js
    src/
      App.jsx
      main.jsx
      styles.css
      api.js
      components/
        AlertTable.jsx
        MetricCard.jsx
        TrafficChart.jsx
  docs/
    aws-deployment.md
```

## Features

- Security dashboard with live summary cards
- Cyber-security command-center UI theme with dark SOC styling
- Live defensive posture panel with risk score, IDS status, email shield, website integrity, and blocklist signals
- Login access with hashed passwords and API access tokens
- Multi-section operations console: Dashboard, Alerts, Traffic, and Reports
- Alert filtering by status, severity, IP address, and attack type
- Alert workflow actions: Open, Investigating, and Resolved
- Alert investigation notes with analyst attribution
- Threat blocklist for high-risk IP addresses
- Admin user management for Admin and Analyst roles
- Authenticated CSV export for alerts and traffic logs
- Realtime spam email detection using sender, subject, body, and link signals
- Realtime original/fake website detection using URL, domain, HTTPS, brand-match, and suspicious extension checks
- Email and website scan history stored in MySQL
- Searchable traffic log history
- Severity breakdown, attack type breakdown, top source IPs, and port activity reports
- Network traffic event submission
- Intrusion scoring using rule-based detection
- Alerts table with severity, attack type, source IP, and status
- MySQL schema for traffic logs, alerts, and system metrics
- AWS deployment guide using EC2 and RDS MySQL

## Quick Start

### 1. Backend

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
python run.py
```

Update `backend/.env` with your MySQL credentials before running against a real database.

### 2. Database

Create a MySQL database named `sentinelx`, then run:

```bash
mysql -u root -p sentinelx < backend/schema.sql
mysql -u root -p sentinelx < backend/seed.sql
```

### 3. Frontend

```bash
cd frontend
npm install
npm run dev
```

Open the Vite URL shown in the terminal, usually `http://localhost:5173`.

## API Endpoints

- `GET /api/health` - API health check
- `POST /api/auth/login` - login and receive an access token
- `POST /api/auth/logout` - invalidate current access token
- `GET /api/auth/me` - current authenticated user
- `GET /api/dashboard` - dashboard metrics and recent alerts
- `GET /api/alerts` - all alerts, with optional `status`, `severity`, and `search` filters
- `PATCH /api/alerts/:id/status` - update alert workflow status
- `GET /api/alerts/:id/notes` - list investigation notes
- `POST /api/alerts/:id/notes` - add investigation note
- `GET /api/traffic` - traffic log history, with optional `protocol` and `search` filters
- `GET /api/reports/summary` - alert status and port activity reports
- `POST /api/email/analyze` - analyze an email as Spam or Not Spam
- `GET /api/email/scans` - recent email scan history
- `POST /api/website/analyze` - analyze whether a website is original or fake/suspicious
- `GET /api/website/scans` - recent website scan history
- `GET /api/blocklist` - list blocked threat sources
- `POST /api/blocklist` - add blocked threat source
- `DELETE /api/blocklist/:id` - remove blocked source, admin only
- `GET /api/users` - list users, admin only
- `POST /api/users` - create user, admin only
- `PATCH /api/users/:id` - update user role/status, admin only
- `GET /api/exports/alerts.csv` - download alerts CSV
- `GET /api/exports/traffic.csv` - download traffic CSV
- `POST /api/traffic` - submit traffic event and run detection

Sample traffic payload:

```json
{
  "source_ip": "192.168.1.44",
  "destination_ip": "10.0.0.5",
  "protocol": "TCP",
  "port": 22,
  "packet_size": 1500,
  "request_count": 300,
  "payload_signature": "ssh brute force attempt"
}
```

## Demo Login

After running `schema.sql` and `seed.sql`, use:

```text
Email: admin@sentinelx.local
Password: admin123
```

Protected API routes require:

```text
Authorization: Bearer your-login-token
```

## Existing Database Upgrade

If you already created the database before the extra feature update, run:

```bash
mysql -u root -p sentinelx < backend/migration_extra_features.sql
```

For the spam email and fake website detection update, also run:

```bash
mysql -u root -p sentinelx < backend/migration_email_website.sql
```
