# MINI SOC – SECURITY OPERATIONS CENTER
## College Academic Project Documentation
**Degree / Course:** Bachelor of Computer Applications (BCA) / B.Tech in Cyber Security & Forensics  
**Subject:** Major Capstone Project – Cyber Security Operations & Incident Defense  
**Academic Year:** 2026 – 2027  

---

## 1. COVER PAGE

```
========================================================================================
                  MINI SOC – SECURITY OPERATIONS CENTER
          AN INTELLIGENT RULE-BASED THREAT DETECTION AND INCIDENT RESPONSE SYSTEM
========================================================================================

                               A Project Report Submitted
                   In Partial Fulfillment of the Requirements for
                                     The Degree of
                       BACHELOR OF COMPUTER APPLICATIONS (BCA)
                                         IN
                                   CYBER SECURITY

                                     Submitted By:
                             [Candidate Name / Roll No.]

                                Under the Guidance of:
                           [Project Guide / Faculty Mentor]
                                Department of Computer Science

                           [COLLEGE / UNIVERSITY NAME]
                               [City, State, Country]
                                     2026 - 2027
```

---

## 2. CERTIFICATE TEMPLATE

```
                              DEPARTMENT OF COMPUTER SCIENCE
                                [COLLEGE / UNIVERSITY NAME]

                                       CERTIFICATE

This is to certify that the project entitled "MINI SOC – SECURITY OPERATIONS CENTER" is 
a bona fide record of independent work carried out by [Student Name], bearing University 
Registration / Roll No: [Roll Number], in partial fulfillment of the requirements for 
the award of the degree of Bachelor of Computer Applications (BCA) / Cyber Security during 
the academic year 2026–2027.


------------------------------                      ------------------------------
      Project Coordinator                                  Head of Department
  Department of Computer Science                     Department of Computer Science



------------------------------                      ------------------------------
      Internal Examiner                                   External Examiner
```

---

## 3. ACKNOWLEDGEMENT

I wish to express my deepest gratitude to our Principal and the Head of the Department for providing the computational resources, laboratory environment, and encouragement necessary for developing this project.

I am immensely indebted to my Project Supervisor and Cyber Security Faculty for their continuous mentorship, architectural guidance, and critical code reviews throughout the development of the **Mini SOC – Security Operations Center**.

Finally, I extend my heartfelt thanks to my family, peers, and fellow cybersecurity lab mates for their unwavering moral support, feedback during simulated penetration testing, and cooperative assistance during the project implementation.

---

## 4. ABSTRACT

Modern digital infrastructures face ceaseless cyber attacks ranging from brute-force authentication attacks and credential stuffing to unauthorized directory traversals and automated reconnaissance scanning. Enterprise-grade Security Operations Centers (SOCs) utilize complex Security Information and Event Management (SIEM) tools such as Splunk, IBM QRadar, or Microsoft Sentinel. However, for academic research, collegiate laboratories, and small-to-medium enterprises, commercial SIEM deployments are prohibitively expensive, computationally resource-heavy, and difficult to comprehend.

This project, **MINI SOC – Security Operations Center**, introduces a lightweight, robust, and complete Security Operations Center built using Python 3, Flask, SQLite, and modern responsive front-end technologies (Bootstrap 5, Chart.js). The platform provides centralized real-time security event telemetry ingestion, a multi-rule threat correlation engine, automated risk stratification (LOW, MEDIUM, HIGH), source IP behavior profiling, analyst alert triage workflows, and one-click incident report generation in both CSV and executive PDF formats. The system operates strictly in defensive mode and includes an isolated RFC 5737 synthetic demonstration generator allowing safe, realistic simulations without external network packet transmission.

---

## 5. INTRODUCTION

A Security Operations Center (SOC) serves as the nerve center for organizational cybersecurity defenses. Its primary mandate is to detect, analyze, triage, and respond to cybersecurity incidents using a combination of technology solutions, threat intelligence feeds, and established analyst workflows.

With cyber threats escalating in volume and sophistication, security teams require automated correlation to sift through thousands of benign system events and isolate critical indicators of compromise (IoCs). The **Mini SOC** project bridges the gap between complex theoretical cyber defense concepts and practical, hands-on implementation. It provides an intuitive, high-tech dark-themed dashboard that mirrors production enterprise SOC environments while maintaining an accessible, single-server Python architectural footprint.

---

## 6. PROBLEM STATEMENT

1. **Volume of Logs:** Organizations generate overwhelming volumes of web and server access logs. Manual inspection by human analysts is impractical and error-prone.
2. **Delayed Threat Detection:** Traditional static log reviews occur retrospectively after data breaches have already taken place.
3. **Lack of Accessible Academic SOC Platforms:** Students studying cyber security often lack hands-on experience with live SOC dashboards, alert triage queues, and correlation rule definitions due to the high software licensing costs and computational demands of enterprise SIEMs.
4. **Credential Abuse Attacks:** Automated botnets launch repeated credential stuffing and brute force attempts that bypass naive error-handling if not tracked across IP addresses and time windows.

---

## 7. OBJECTIVES

- Design and implement a secure, authenticated multi-view web application for SOC analysts.
- Construct a parameterized SQLite security database modeling users, events, alerts, and audit logs.
- Develop a rule-based Threat Detection Engine to automatically correlate events and flag:
  - Brute force and repeated failed login attempts.
  - Repeated restricted-resource directory traversals (e.g., `/.env`, `/etc/passwd`).
  - Repeated unauthorized endpoint access attempts.
  - Anomalous or suspicious authentication behaviors.
- Formulate standardized alert outputs with risk severity scoring (LOW, MEDIUM, HIGH), root-cause reasoning, and recommended defensive actions.
- Provide interactive IP activity tracking and visualization.
- Deliver automated executive and technical compliance reports in both CSV and PDF formats.
- Integrate an interactive simulation sandbox (Demo Mode) utilizing reserved RFC 5737 test IP blocks.

---

## 8. SCOPE

### Included in Scope:
- Defensive security event telemetry ingestion and logging.
- Rule correlation and threshold-triggered alert generation.
- Real-time analyst alert resolution and mitigation auditing.
- Aggregated IP reputation monitoring.
- Export of compliance audit logs and executive summaries in CSV and ReportLab-generated PDF.
- Synthetic attack simulation for educational demonstration.

### Excluded from Scope (Out of Scope):
- Active offensive network exploitation or external vulnerability scanning.
- Kernel-level packet sniffing or raw PCAP capture (focus is on application and perimeter layer telemetry).
- Cloud-scale distributed log streaming (Kafka/Elasticsearch clustering).

---

## 9. EXISTING SYSTEM VS. PROPOSED SYSTEM

| Parameter | Existing Traditional Log Approach | Proposed Mini SOC System |
| :--- | :--- | :--- |
| **Log Inspection** | Manual parsing of text log files (`access.log`, `auth.log`). | Centralized graphical telemetry dashboard with interactive charts. |
| **Threat Detection** | Static keyword searches (e.g., `grep 401 access.log`). | Dynamic rule correlation engine with configurable thresholds. |
| **Alert Notification** | None; requires manual alerting. | Automated alerts queue classified by severity (LOW, MED, HIGH). |
| **Analyst Triage** | Disjointed tracking on spreadsheets or ticketing notes. | Integrated alert resolution workflow with audit trail. |
| **IP Behavior Profiling** | Difficult to aggregate across days or endpoints. | Dedicated IP Activity Monitor tracking hits, failed logins, and threats. |
| **Reporting** | Manual document preparation taking hours. | One-click automated CSV and professional PDF executive generation. |
| **Cost & Footprint** | Enterprise SIEMs cost \$10,000+ per year; gigabytes of RAM. | Zero license cost; runs on standard hardware using Python 3 & SQLite. |

---

## 10. TECHNOLOGY USED

- **Backend Programming Language:** Python 3.13 / Python 3.x
- **Web Application Framework:** Flask 3.0+
- **Security & Password Hashing:** Werkzeug (`scrypt` password hashing, secure session management)
- **Database Engine:** SQLite 3 (ACID compliant, zero configuration, parameterized SQL queries)
- **PDF Generation Engine:** ReportLab 4.x / 5.x (Vector-based PDF generation)
- **Frontend Architecture:** HTML5, CSS3 (Custom Dark Cyber SOC Theme), JavaScript (ES6)
- **UI Framework:** Bootstrap 5.3 & Bootstrap Icons
- **Data Visualization:** Chart.js 4.4 (Doughnut, Line, and Bar charts)
- **Testing Framework:** Python `unittest` module

---

## 11. SYSTEM ARCHITECTURE

```
+--------------------------------------------------------------------------------+
|                                CLIENT BROWSER                                  |
|   - Modern Dark-Themed SOC Dashboard (Bootstrap 5, Chart.js, Vanilla ES6)      |
|   - Real-time Alert Triage, Security Filter Bar, Simulation Control Panel      |
+--------------------------------------------------------------------------------+
                                       |
                                HTTP / JSON REST
                                       |
                                       v
+--------------------------------------------------------------------------------+
|                         FLASK APPLICATION SERVER (app.py)                     |
|  +--------------------+  +----------------------+  +------------------------+  |
|  | Authentication     |  | Session Management   |  | Route Controllers      |  |
|  | & Login Protection |  | (HttpOnly, SameSite) |  | (/events, /alerts, etc)|  |
|  +--------------------+  +----------------------+  +------------------------+  |
+--------------------------------------------------------------------------------+
         |                                |                           |
         v                                v                           v
+-------------------+           +-------------------+       +--------------------+
|  THREAT DETECTION |           |    DATABASE ORM   |       |  REPORT GENERATION |
|  ENGINE           |           |   (database.py)   |       |    (reports.py)    |
|   (detector.py)   |           +-------------------+       +--------------------+
| - Brute Force     |                     |                 | - CSV Streaming    |
| - Traversal Probe |                     v                 | - ReportLab PDF    |
| - Anomalous Auth  |           +-------------------+       +--------------------+
+-------------------+           |  SQLite DATABASE  |
                                | (database/soc.db) |
                                +-------------------+
```

---

## 12. DATA FLOW DIAGRAM (DFD)

### Level 0 DFD (Context Diagram):

```
[Security Events / Demo Telemetry] ---> [  MINI SOC PLATFORM  ] ---> [Analyst Dashboard]
[SOC Analyst Credentials]          ---> [  (Core System)      ] ---> [Executive PDF Report]
                                                                ---> [Alert Notifications]
```

### Level 1 DFD:

```
[Incoming Event] 
       │
       ▼
(1.0 Ingestion & Validation) ───► [Write to security_events Table]
       │
       ▼
(2.0 Rule Engine Evaluation) ───► [Query Historical Counts & Thresholds]
       │
       ▼ (Condition Met: Threshold Exceeded)
(3.0 Alert Generation)       ───► [Insert / Update alerts Table]
       │
       ▼
(4.0 Dashboard Streaming)    ───► [JSON Telemetry API] ───► [Analyst UI]
       │
       ▼
(5.0 Analyst Remediation)    ───► [Update Alert Status = RESOLVED] ───► [activity_logs]
```

---

## 13. ENTITY RELATIONSHIP (ER) DIAGRAM

```
+------------------+         +-----------------------+
|      users       |         |    activity_logs      |
+------------------+         +-----------------------+
| id (PK)          |         | id (PK)               |
| username (UNIQUE)|         | timestamp             |
| password_hash    |         | user                  |
| role             |         | action                |
| created_at       |         | details               |
| last_login       |         | ip_address            |
+------------------+         +-----------------------+
                                         ▲
                                         │ Records Analyst Actions
+-----------------------+                │
|    security_events    |                │
+-----------------------+                │
| id (PK)               |                │
| timestamp             |                │
| source_ip             | ──┐ Correlates │
| event_type            |   │            │
| status                |   ▼            │
| risk_level            | +-----------------------+
| endpoint              | |        alerts         |
| user_agent            | +-----------------------+
| details               | | id (PK)               |
| is_demo               | | alert_name            |
+-----------------------+ | timestamp             |
                          | risk_level            |
                          | source_ip             |
                          | reason                |
                          | recommended_action    |
                          | status (OPEN/RESOLVED)|
                          | resolved_at           |
                          | resolved_by           |
                          | event_count           |
                          | is_demo               |
                          +-----------------------+
```

---

## 14. MODULE DESCRIPTION

1. **`app.py` (Core Controller):**
   - Implements authentication session verification (`@login_required`).
   - Manages HTTP routes for the dashboard, events list, alerts console, IP monitoring, report export, and simulation endpoints.
   - Enforces security response headers (`X-Frame-Options`, `X-Content-Type-Options`, `X-XSS-Protection`).
2. **`database.py` (Persistence Layer):**
   - Manages connection lifecycle and SQLite row mapping.
   - Implements parameterized query execution preventing SQL Injection.
   - Houses data aggregation queries (event distributions, time-series counts, IP behavior metrics).
   - Contains seed and purge operations for synthetic demo data.
3. **`detector.py` (Threat Detection Engine):**
   - Evaluates incoming events in real time and provides scheduled batch analysis.
   - Correlates brute-force patterns, directory traversal attempts, and API privilege escalation.
   - Emits structured alerts with actionable remediation guidance.
4. **`reports.py` (Audit & Executive Reporting):**
   - Generates CSV exports for event streams and alert records.
   - Compiles formal PDF incident reports complete with metrics, risk tables, and executive summaries.
5. **`static/js/dashboard.js` (Frontend Telemetry Engine):**
   - Initializes and renders Chart.js visualizations.
   - Executes asynchronous AJAX calls for demo generation, attack simulation, and instant alert resolution.

---

## 15. IMPLEMENTATION

### Key Algorithms & Rules:

1. **Failed Login Brute-Force Rule:**
   - Threshold: $\ge 3$ failed logins from identical source IP.
   - Severity: HIGH
   - Remediation: Temporary IP ban at firewall layer, account freeze, enforce MFA.
2. **Restricted Resource Access Rule:**
   - Targets: `/.env`, `/admin/config.php`, `/etc/passwd`, `/wp-login.php`.
   - Threshold: $\ge 2$ attempts from identical source IP.
   - Severity: HIGH
   - Remediation: Edge perimeter block, directory listing audit, web root hardening.
3. **Unauthorized API Access Rule:**
   - Threshold: $\ge 3$ 401/403 access attempts.
   - Severity: MEDIUM
   - Remediation: API token invalidation, role-based access control audit.
4. **Anomalous Login Activity:**
   - Signatures: Scripted User-Agents (`Hydra`, `Nikto`, `Masscan`, `CustomScript/1.0`).
   - Severity: MEDIUM
   - Remediation: Out-of-band identity challenge, active session revocation.

---

## 16. TESTING & VALIDATION

A comprehensive automated test suite is implemented in `tests/test_app.py` utilizing Python's `unittest` framework:

| Test Case ID | Test Description | Target Module | Expected Result | Status |
| :--- | :--- | :--- | :--- | :--- |
| **TC-01** | Database schema & initial admin creation | `database.py` | 4 tables created; admin user present | **PASS** |
| **TC-02** | Invalid admin login attempt | `app.py` | Rejection; FAILED_LOGIN logged to DB | **PASS** |
| **TC-03** | Valid admin login & session creation | `app.py` | 200 OK; access granted to SOC console | **PASS** |
| **TC-04** | Security event ingestion & filtering | `database.py` | Query returns filtered records | **PASS** |
| **TC-05** | Brute force threshold correlation | `detector.py` | HIGH risk alert generated upon $\ge 3$ fails | **PASS** |
| **TC-06** | Alert triage & resolution workflow | `app.py` / `database.py` | Alert status changes to RESOLVED; timestamped | **PASS** |
| **TC-07** | Source IP activity aggregation | `database.py` | Correct count of hits, fails, and risk rating | **PASS** |
| **TC-08** | CSV event & alert export | `reports.py` | Valid CSV output stream with headers | **PASS** |
| **TC-09** | Executive PDF document generation | `reports.py` | Valid PDF binary starting with `%PDF` | **PASS** |
| **TC-10** | Demo data seed and clear cycle | `database.py` | 25+ events created; cleanly purged on clear | **PASS** |

---

## 17. SCREENSHOTS & USER INTERFACE GUIDE

1. **Authentication Portal (`/login`):**
   - High-tech dark interface with analyst identity prompt.
   - Includes demo credential helper: `admin` / `admin123`.
2. **Main SOC Dashboard (`/dashboard`):**
   - Top operational status bar: "SOC STATUS: OPERATIONAL" (pulsing green indicator).
   - 5 KPI metric cards: Total Events, Threats Detected, High-Risk Alerts, Failed Logins, Resolved Incidents.
   - Live telemetry charts: Event Timeline (Line Chart), Risk Severity Distribution (Doughnut Chart), Top Signatures (Bar Chart).
   - Recent activity audit feed and active alert triage queue.
3. **Security Event Monitoring (`/events`):**
   - Filter bar supporting search by keyword, risk level, event type, and status code.
   - Color-coded badges for quick identification of critical events.
4. **Threat Alerts Console (`/alerts`):**
   - Severity filters (HIGH, MEDIUM, LOW) and status filters (OPEN, RESOLVED).
   - Interactive "Resolve Alert" button with instantaneous AJAX status change.
   - Displays correlated event counts and recommended defensive actions.
5. **IP Activity Monitor (`/ip-monitoring`):**
   - Consolidated IP table displaying total event count, failed logins, high-risk hits, and assessed risk posture.
   - One-click link to inspect all events linked to any specific IP.
6. **Report Generation Center (`/reports`):**
   - Card deck providing one-click downloads for PDF Executive Reports, CSV Events, and CSV Alerts.

---

## 18. ADVANTAGES

- **Zero Software License Fees:** Built entirely on open-source technologies (Python, SQLite, Bootstrap, Chart.js).
- **High Portability:** Runs on any Windows, macOS, or Linux platform with standard Python 3.
- **Enterprise-Grade UI Experience:** Implements a modern dark cyber SOC theme mirroring production commercial tools.
- **Realistic Safe Simulation:** Uses RFC 5737 test IP blocks for safe student experiments without external network risks.
- **Instant Incident Remediation Workflow:** Analysts can triage and resolve alerts with permanent audit logging.
- **Automated Reporting:** Generates professional executive PDF deliverables in seconds.

---

## 19. LIMITATIONS

- **Single-Server Scope:** Designed for college laboratories, capstone demonstrations, and small installations rather than multi-terabyte enterprise log clusters.
- **Rule-Based Engine:** Current detection utilizes deterministic threshold rules rather than machine-learning behavioral anomaly detection.
- **Passive Ingestion:** Does not automatically modify external production firewall configurations directly (defensive guidance is provided to the analyst).

---

## 20. FUTURE SCOPE

- **Machine Learning Integration:** Incorporating unsupervised clustering (Isolation Forests / K-Means) to detect zero-day anomaly deviations.
- **STIX / TAXII Threat Intelligence Feeds:** Ingesting live indicators of compromise (IoCs) from open-source threat intelligence platforms (AlienVault OTX, MISP).
- **Automated SOAR Playbooks:** Triggering automated Webhook actions to update iptables / Cloudflare WAF rules automatically upon alert generation.
- **Multi-Factor Authentication (MFA):** Adding TOTP-based Google Authenticator support for analyst logins.

---

## 21. CONCLUSION

The **Mini SOC – Security Operations Center** successfully accomplishes its design goals of providing a fully functional, highly visual, and educational cybersecurity incident detection and response platform. By unifying event monitoring, threshold-based threat correlation, source IP profiling, alert resolution, and executive PDF reporting into a cohesive dark-themed web environment, the project bridges the gap between academic cybersecurity theory and real-world SOC analyst operations.

---

## 22. REFERENCES

1. Scarfone, K., & Mell, P. (2012). *Guide to Intrusion Detection and Prevention Systems (IDPS)*. NIST Special Publication 800-94.
2. Chuvakin, A., Schmidt, K. L., & Phillips, C. (2012). *Logging and Log Management: The Authoritative Guide to Understanding the Concepts to the Implementation*. Syngress.
3. Grinberg, M. (2018). *Flask Web Development: Developing Web Applications with Python*. O'Reilly Media.
4. RFC 5737: *IPv4 Address Blocks Reserved for Documentation* (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
5. OWASP Foundation (2021). *OWASP Top 10 Web Application Security Risks*.
6. ReportLab Inc. (2024). *ReportLab PDF Generation User Guide*.
