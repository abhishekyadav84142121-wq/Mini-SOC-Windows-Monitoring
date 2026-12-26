# MINI SOC – Windows Security Operations Center (v2.0)

A college-level (BCA / B.Tech Cyber Security) defensive **Security Operations Center (SOC)** built with **Python 3, Flask, SQLite, HTML5, CSS3, JavaScript, Bootstrap 5, Chart.js, and ReportLab**.

Upgraded with **read-only Windows 10/11 Security Event Log monitoring (Event IDs 4624, 4625, 4634)**, strict **Real Mode vs Demo Mode separation**, **CSRF protection**, **EventRecordID deduplication**, **transparent rule-based threat detection**, **IP classification**, **event forensic details**, **alert investigation workflows**, and **Real/Demo-labeled CSV & PDF reports**.

---

## Core Features

1. **Real Windows Security Log Integration (`win_log_collector.py`)**
   - Strictly **read-only** collection using built-in Windows `wevtutil qe Security` XML query (no third-party C extensions required).
   - Supports Event IDs:
     - **`4624`** – Successful logon
     - **`4625`** – Failed logon (includes Windows status/substatus reason mapping without passwords)
     - **`4634`** – Account logoff
   - Extracts timestamp, username, domain, logon type, source IP, workstation, computer name, Windows Event ID, and `EventRecordID`.
   - Never modifies Windows accounts, passwords, firewall rules, audit policies, or event logs.
   - Deduplicates real Windows events using a SQLite `UNIQUE` index on `event_record_id`.
   - Handles missing fields safely (never invents IP addresses; displays `Local / N/A` or `—`).
   - Shows honest collection status (`SUCCESS`, `ACCESS_DENIED`, `UNAVAILABLE`, `ERROR`) and last successful collection timestamp.

2. **Strict Real Mode vs Demo Mode Separation**
   - **Data Origin Labels:**
     - `REAL` – Authentic Windows Security Event Log events (`4624`/`4625`/`4634`).
     - `APP` – Real login/logout/failed-login events on the Mini SOC web console itself.
     - `DEMO` – Synthetic RFC 5737 test records (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
   - **One-click Mode Switcher in Topbar:** `REAL` (Windows + App Auth, no Demo), `WIN ONLY` (strictly Windows logs), `DEMO` (synthetic data only), `ALL` (combined with individual origin badges).
   - Detection rules evaluate `REAL`, `APP`, and `DEMO` partitions **independently** so origins never mix.
   - Clearing Demo Data **never** deletes Real Windows or App Auth records.

3. **Transparent Rule-Based Threat Detection (`detector.py`)**
   - `RULE-001` – Repeated Failed Login Attempts (≥ 3 in 30 min from same IP → `HIGH`; ≥ 10 → `CRITICAL`).
   - `RULE-002` – Multiple Failed Logins Followed by Successful Login (≥ 3 failures followed by success within 30 min → `HIGH` / `CRITICAL`).
   - `RULE-003` – Repeated Account Authentication Failures (≥ 4 failures targeting same account).
   - `RULE-004` – Unusual Login Activity (00:00–05:00 local time, RemoteInteractive RDP Type 10, or scripted user-agent).
   - `RULE-005` – Repeated Restricted-Resource Access (demo/app web paths).
   - `RULE-006` – Repeated Unauthorized Access Attempts.
   - Every alert is clearly labeled as **potential suspicious activity (not a confirmed attack)** and stores factual evidence + linked event IDs.

4. **Enterprise Dark-Theme SOC Dashboard & Views**
   - 6 KPI Cards: **Total Security Events**, **Failed Logins**, **Successful Logins**, **Active Alerts**, **High Risk Events**, **Resolved Alerts**.
   - Separate Real Windows / App Auth / Demo count cards.
   - Charts: Multi-series Authentication Timeline (Total, Failed 4625, Success 4624), Severity Breakdown (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), and Activity by Event Type.
   - **Event Details Page** (`/events/<id>`) and **Alert Investigation Workflow** (`/alerts/<id>` with `OPEN` → `INVESTIGATING` → `RESOLVED` + analyst notes).
   - **IP Activity Monitor** (`/ip-monitoring`) classifying `Loopback`, `Private`, `Link-Local`, `Public`, `Documentation / Demo`, and `Local / N/A` using Python's `ipaddress` module (no invented geolocation).

5. **Report Center (`/reports`)**
   - Export **PDF** and **CSV** reports filtered by **Data Origin**, **Date Range**, and **Severity**.
   - Every PDF includes a clear `REAL` / `APP` / `DEMO` classification banner, report generation timestamp, date range, event counts, alert severity breakdown, collector status, and detection reasons.

6. **Security Hardening**
   - `scrypt` password hashing (Werkzeug).
   - CSRF protection on all state-changing forms & AJAX requests.
   - Hardened cookies (`HttpOnly`, `SameSite=Lax`) and HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `X-XSS-Protection`, `Referrer-Policy`).
   - 100% parameterized SQLite queries.

---

## Project Structure

```
Mini-SOC/
├── app.py                   # Flask server, CSRF protection, mode switcher, APIs
├── database.py              # SQLite schema, safe migrations, deduplication, queries
├── detector.py              # Rule-based threat detection (REAL/APP/DEMO isolated)
├── win_log_collector.py     # Read-only Windows 4624/4625/4634 XML collector & IP classifier
├── reports.py               # Labeled CSV & PDF report generator
├── requirements.txt         # Python dependencies
├── README.md                # Setup, usage, and mode switching guide
├── database/
│   └── soc.db               # SQLite database (auto-migrated safely)
├── templates/
│   ├── base.html            # Dark SOC sidebar, topbar, mode switcher, collector bar
│   ├── login.html           # CSRF-protected admin authentication
│   ├── dashboard.html       # 6 KPI cards, origin counts, charts, recent tables
│   ├── events.html          # Search & filters (date, user, event ID, severity, origin)
│   ├── event_detail.html    # Forensic event inspection page
│   ├── alerts.html          # Alert triage queue
│   ├── alert_detail.html    # Alert investigation & resolution workflow
│   ├── ip_monitoring.html   # Source IP classification & counts
│   └── reports.html         # Date/origin-filtered PDF & CSV Report Center
├── static/
│   ├── css/style.css        # Enterprise dark SOC theme
│   └── js/dashboard.js      # CSRF-safe AJAX, Chart.js rendering, collector actions
├── tests/
│   ├── test_app.py                  # Core unit tests
│   └── test_enterprise_upgrade.py   # Windows XML, dedup, rules, IP, CSRF, reports tests
└── docs/
    └── project_documentation.md     # College project report documentation
```

---

## How to Run on Windows 10 / 11

### Option A: Standard Run (App Auth Mode & Demo Mode; Windows Log Collection shows Access Denied unless elevated)
```powershell
cd "C:\Users\my\.gemini\antigravity\scratch\Mini-SOC"
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

### Option B: Collect Real Windows Security Event Logs (Recommended for Real Mode)
Windows restricts reading the `Security` event log to Administrators or members of **Event Log Readers**.
1. Right-click **PowerShell** (or Command Prompt) → **Run as administrator**.
2. Run:
   ```powershell
   cd "C:\Users\my\.gemini\antigravity\scratch\Mini-SOC"
   venv\Scripts\activate
   python app.py
   ```
3. Open **http://127.0.0.1:5000** in your browser and sign in.
4. Click **Collect Windows Logs** in the top bar (or Collector banner).
   - Events `4624`, `4625`, and `4634` are read **strictly read-only** and stored with `REAL` origin badges.
   - Re-running collection automatically skips duplicates via `EventRecordID`.

*(Note: Never disable UAC, firewall, or Windows security features. The collector is strictly read-only.)*

---

## Default Login Credentials

| Field | Value |
| :--- | :--- |
| **URL** | `http://127.0.0.1:5000` |
| **Username** | `admin` |
| **Password** | `admin123` |

---

## How to Switch Between Real Mode and Demo Mode

Use the **mode switcher** in the top navigation bar:
- **`REAL`** – Shows authentic Windows Security Logs (`REAL`) plus real Mini SOC console logins (`APP`). **Demo Data is hidden.**
- **`WIN ONLY`** – Strictly shows only Windows Security Event Log records (`4624`, `4625`, `4634`).
- **`DEMO`** – Shows only synthetic RFC 5737 demo data for classroom demos. Provides buttons to **Load Demo Events**, **Simulate Failed Login (Demo)**, and **Clear Demo Data** (which never touches Real/App records).
- **`ALL`** – Shows all records together with explicit `REAL`, `APP`, and `DEMO` badges.

---

## Running Automated Tests

```powershell
python -m unittest discover -s tests -p "test_app.py" -v
python -m unittest discover -s tests -p "test_enterprise_upgrade.py" -v
```
