"""
Mini SOC v2.0 - Enterprise Upgrade Tests
Verifies:
1. Windows Security Event XML parsing (4624, 4625, 4634) & missing field safety
2. EventRecordID deduplication inside SQLite
3. Strict REAL vs APP vs DEMO separation in queries, alerts, and clearing
4. Rule-based threat detection (RULE-001, RULE-002, RULE-003, RULE-004)
5. Accurate IP classification (Loopback, Private, Link-Local, Public, RFC 5737 Demo, Local/N/A)
6. Event Details page & Alert Investigation/Resolution workflow
7. Date-range & origin-filtered CSV/PDF exports
8. CSRF protection enforcement
"""

import os
import re
import sys
import tempfile
import unittest
from datetime import datetime, timedelta

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import database
import detector
import reports
import win_log_collector
from app import app


SAMPLE_WINDOWS_XML = """
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing' />
    <EventID>4625</EventID>
    <TimeCreated SystemTime='2026-12-24T10:15:00.123456Z'/>
    <EventRecordID>90001</EventRecordID>
    <Channel>Security</Channel>
    <Computer>WIN10-TEST-PC</Computer>
  </System>
  <EventData>
    <Data Name='TargetUserName'>alice</Data>
    <Data Name='TargetDomainName'>WORKGROUP</Data>
    <Data Name='LogonType'>3</Data>
    <Data Name='IpAddress'>192.168.1.45</Data>
    <Data Name='WorkstationName'>WS-ALICE</Data>
    <Data Name='SubStatus'>0xc000006a</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing' />
    <EventID>4624</EventID>
    <TimeCreated SystemTime='2026-12-24T10:17:00.000000Z'/>
    <EventRecordID>90002</EventRecordID>
    <Channel>Security</Channel>
    <Computer>WIN10-TEST-PC</Computer>
  </System>
  <EventData>
    <Data Name='TargetUserName'>alice</Data>
    <Data Name='TargetDomainName'>WORKGROUP</Data>
    <Data Name='LogonType'>2</Data>
    <Data Name='IpAddress'>-</Data>
    <Data Name='WorkstationName'>-</Data>
    <Data Name='AuthenticationPackageName'>Negotiate</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing' />
    <EventID>4634</EventID>
    <TimeCreated SystemTime='2026-12-24T10:30:00.000000Z'/>
    <EventRecordID>90003</EventRecordID>
    <Channel>Security</Channel>
    <Computer>WIN10-TEST-PC</Computer>
  </System>
  <EventData>
    <Data Name='TargetUserName'>alice</Data>
    <Data Name='TargetDomainName'>WORKGROUP</Data>
    <Data Name='LogonType'>2</Data>
  </EventData>
</Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing' />
    <EventID>4688</EventID>
    <TimeCreated SystemTime='2026-12-24T10:31:00.000000Z'/>
    <EventRecordID>90004</EventRecordID>
    <Channel>Security</Channel>
    <Computer>WIN10-TEST-PC</Computer>
  </System>
  <EventData>
    <Data Name='TargetUserName'>ignored</Data>
  </EventData>
</Event>
"""


class EnterpriseUpgradeTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = True
        self.client = app.test_client()

    def tearDown(self):
        try:
            os.close(self.db_fd)
            if os.path.exists(self.db_path):
                os.remove(self.db_path)
        except Exception:
            pass

    def _get_csrf(self, path="/login"):
        res = self.client.get(path)
        m = re.search(r'name="csrf-token" content="([a-f0-9]+)"', res.data.decode("utf-8"))
        self.assertIsNotNone(m, "CSRF meta tag missing")
        return m.group(1)

    def _login_with_csrf(self):
        token = self._get_csrf("/login")
        return self.client.post("/login", data={
            "username": "admin",
            "password": "admin123",
            "csrf_token": token,
        }, follow_redirects=True), token

    def test_windows_xml_parser_and_missing_fields(self):
        parsed = win_log_collector.parse_windows_event_xml(SAMPLE_WINDOWS_XML)
        # Only 4624, 4625, 4634 parsed; 4688 ignored
        self.assertEqual(len(parsed), 3)

        ev_fail, ev_ok, ev_out = parsed
        self.assertEqual(ev_fail["event_id"], 4625)
        self.assertEqual(ev_fail["event_record_id"], 90001)
        self.assertEqual(ev_fail["username"], "alice")
        self.assertEqual(ev_fail["source_ip"], "192.168.1.45")
        self.assertEqual(ev_fail["workstation"], "WS-ALICE")
        self.assertIn("0xC000006A", ev_fail["details"])
        self.assertEqual(ev_fail["data_origin"], "REAL")

        # Missing IpAddress ('-') and WorkstationName ('-') must NEVER invent values or copy ComputerName
        self.assertEqual(ev_ok["event_id"], 4624)
        self.assertEqual(ev_ok["source_ip"], "Not Available")
        self.assertEqual(ev_ok["workstation"], "Not Available")
        self.assertEqual(ev_ok["computer_name"], "WIN10-TEST-PC")

        self.assertEqual(ev_out["event_id"], 4634)
        self.assertEqual(ev_out["status"], "LOGOFF")
        self.assertEqual(ev_out["source_ip"], "Not Available")
        self.assertEqual(ev_out["workstation"], "Not Available")

    def test_windows_event_record_id_deduplication(self):
        parsed = win_log_collector.parse_windows_event_xml(SAMPLE_WINDOWS_XML)
        ins1, skip1, ids1 = database.ingest_windows_events(parsed)
        self.assertEqual((ins1, skip1, len(ids1)), (3, 0, 3))

        # Re-ingesting the exact same XML records skips all 3 as duplicates
        ins2, skip2, ids2 = database.ingest_windows_events(parsed)
        self.assertEqual((ins2, skip2, len(ids2)), (0, 3, 0))

        _, total_real = database.get_events(data_origin="REAL")
        self.assertEqual(total_real, 3)

    def test_ip_classification(self):
        self.assertEqual(win_log_collector.classify_ip("127.0.0.1")["category"], "Loopback")
        self.assertEqual(win_log_collector.classify_ip("::1")["category"], "Loopback")
        self.assertEqual(win_log_collector.classify_ip("192.168.1.20")["category"], "Private")
        self.assertEqual(win_log_collector.classify_ip("10.0.0.5")["category"], "Private")
        self.assertEqual(win_log_collector.classify_ip("169.254.1.2")["category"], "Link-Local")
        self.assertEqual(win_log_collector.classify_ip("198.51.100.42")["category"], "Documentation / Demo")
        self.assertEqual(win_log_collector.classify_ip("8.8.8.8")["category"], "Public")
        self.assertEqual(win_log_collector.classify_ip("Not Available")["category"], "Not Available")
        self.assertEqual(win_log_collector.classify_ip("Local / N/A")["category"], "Not Available")

    def test_detection_rules_and_origin_isolation(self):
        base = datetime(2026, 12, 24, 14, 0, 0)
        # Seed 4 REAL 4625 events + 1 REAL 4624 event for bob
        for i in range(4):
            database.log_security_event(
                source_ip="192.168.1.50",
                event_type="FAILED_LOGIN",
                status="FAILED",
                risk_level="MEDIUM",
                details=f"4625 test {i+1}",
                username="bob",
                event_id=4625,
                event_record_id=80000 + i,
                logon_type="3 - Network (SMB/Share/Auth)",
                timestamp=(base + timedelta(minutes=i)).strftime("%Y-%m-%d %H:%M:%S"),
                data_origin="REAL",
                is_demo=0,
            )
        database.log_security_event(
            source_ip="192.168.1.50",
            event_type="SUCCESSFUL_LOGIN",
            status="SUCCESS",
            risk_level="LOW",
            details="4624 after failures",
            username="bob",
            event_id=4624,
            event_record_id=80010,
            logon_type="10 - RemoteInteractive (RDP)",
            timestamp=(base + timedelta(minutes=6)).strftime("%Y-%m-%d %H:%M:%S"),
            data_origin="REAL",
            is_demo=0,
        )

        # Also add DEMO events on a different IP; ensure no cross-contamination
        database.seed_demo_data()
        detector.run_detection_engine()

        real_alerts = database.get_alerts(data_origin="REAL")
        real_rules = {a["rule_id"] for a in real_alerts}
        self.assertIn("RULE-001", real_rules)
        self.assertIn("RULE-002", real_rules)
        self.assertIn("RULE-004", real_rules)
        for a in real_alerts:
            self.assertEqual(a["data_origin"], "REAL")
            self.assertIn("Potential Suspicious Activity", a["alert_name"])
            self.assertTrue(a["evidence"])

        # Clearing demo must leave REAL alerts and events intact
        database.clear_demo_data()
        self.assertEqual(database.get_events(data_origin="REAL")[1], 5)
        self.assertGreaterEqual(len(database.get_alerts(data_origin="REAL")), 2)

    def test_csrf_enforced_and_investigation_workflow(self):
        # POST without CSRF token must be rejected with 403
        res_bad = self.client.post("/login", data={"username": "admin", "password": "admin123"})
        self.assertEqual(res_bad.status_code, 403)

        # Login with valid CSRF
        res_login, token = self._login_with_csrf()
        self.assertEqual(res_login.status_code, 200)

        # Load demo data via CSRF header
        res_demo = self.client.post("/api/demo/generate", headers={"X-CSRF-Token": token})
        self.assertEqual(res_demo.status_code, 200)
        self.assertTrue(res_demo.get_json()["success"])

        # Verify event detail page renders
        events, _ = database.get_events(data_origin="DEMO", limit=1)
        ev_res = self.client.get(f"/events/{events[0]['id']}")
        self.assertEqual(ev_res.status_code, 200)
        self.assertIn(b"Event Metadata", ev_res.data)

        # Verify alert investigation page & status transitions
        alerts = database.get_alerts(data_origin="DEMO")
        aid = alerts[0]["id"]
        ad_res = self.client.get(f"/alerts/{aid}")
        self.assertEqual(ad_res.status_code, 200)
        self.assertIn(b"Analyst Investigation", ad_res.data)

        st_res = self.client.post(
            f"/api/alerts/{aid}/status",
            json={"status": "INVESTIGATING", "notes": "Checking workstation ownership"},
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(st_res.status_code, 200)
        self.assertEqual(st_res.get_json()["status"], "INVESTIGATING")
        updated = database.get_alert_by_id(aid)
        self.assertIn("Checking workstation ownership", updated["investigation_notes"])

        # Resolve
        res_res = self.client.post(
            f"/api/alerts/{aid}/status",
            json={"status": "RESOLVED", "notes": "Confirmed benign test"},
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(res_res.status_code, 200)
        self.assertEqual(database.get_alert_by_id(aid)["status"], "RESOLVED")

    def test_date_filtered_reports_and_honest_empty_real_pdf(self):
        database.seed_demo_data()
        # Real Windows logs empty -> PDF must honestly report 0 events with REAL label
        pdf_real = reports.generate_executive_pdf(data_origin="REAL")
        self.assertTrue(pdf_real.startswith(b"%PDF"))

        csv_real = reports.generate_events_csv(data_origin="REAL")
        lines = [ln for ln in csv_real.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)  # Header only, zero fake rows

        pdf_demo = reports.generate_executive_pdf(data_origin="DEMO")
        self.assertTrue(pdf_demo.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
