"""
Mini SOC - Security Operations Center
Automated Test Suite: Core unit tests (updated for v2.0 Real/Demo separation & CSRF compatibility).
"""

import os
import sys
import tempfile
import unittest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import database
import detector
import reports
from app import app


class MiniSOCTestCase(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        database.DB_PATH = self.db_path
        database.init_db()

        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        self.client = app.test_client()

    def tearDown(self):
        try:
            os.close(self.db_fd)
            if os.path.exists(self.db_path):
                os.remove(self.db_path)
        except Exception:
            pass

    def login_admin(self):
        return self.client.post("/login", data={
            "username": "admin",
            "password": "admin123",
        }, follow_redirects=True)

    def test_database_initialization(self):
        conn = database.get_db_connection()
        cursor = conn.cursor()
        for tbl in ("users", "security_events", "alerts", "activity_logs", "collection_runs"):
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (tbl,))
            self.assertIsNotNone(cursor.fetchone(), f"Table {tbl} must exist.")
        cursor.execute("SELECT username FROM users WHERE username = 'admin'")
        self.assertIsNotNone(cursor.fetchone())
        conn.close()

    def test_admin_authentication_success_and_failure(self):
        res_fail = self.client.post("/login", data={
            "username": "admin",
            "password": "wrongpassword",
        }, follow_redirects=True)
        self.assertIn(b"Invalid credentials", res_fail.data)

        conn = database.get_db_connection()
        ev = conn.execute("SELECT * FROM security_events WHERE event_type = 'FAILED_LOGIN'").fetchone()
        self.assertIsNotNone(ev)
        self.assertEqual(ev["data_origin"], "APP")
        conn.close()

        res_success = self.login_admin()
        self.assertIn(b"Access granted to SOC console", res_success.data)
        self.assertIn(b"MINI SOC", res_success.data)

    def test_security_event_logging(self):
        event_id = database.log_security_event(
            source_ip="198.51.100.20",
            event_type="UNAUTHORIZED_ACCESS",
            status="BLOCKED",
            risk_level="HIGH",
            endpoint="/api/v1/internal",
            user_agent="TestRunner/1.0",
            details="Test unauthorized access logging",
            is_demo=1,
            data_origin="DEMO",
        )
        self.assertIsInstance(event_id, int)
        events, count = database.get_events(risk_level="HIGH", data_origin="DEMO")
        self.assertGreaterEqual(count, 1)
        self.assertEqual(events[0]["source_ip"], "198.51.100.20")

    def test_failed_login_detection_and_alert_generation(self):
        test_attacker_ip = "198.51.100.99"
        for i in range(3):
            database.log_security_event(
                source_ip=test_attacker_ip,
                event_type="FAILED_LOGIN",
                status="FAILED",
                risk_level="HIGH",
                endpoint="/login",
                details=f"Simulated attempt {i+1}",
                username="demo_user",
                event_id=4625,
                data_origin="DEMO",
                is_demo=1,
            )
        detector.evaluate_event({
            "source_ip": test_attacker_ip,
            "event_type": "FAILED_LOGIN",
            "data_origin": "DEMO",
            "is_demo": 1,
        })

        alerts = database.get_alerts(risk_level="HIGH", data_origin="DEMO")
        self.assertGreaterEqual(len(alerts), 1)
        matched = next((a for a in alerts if a["source_ip"] == test_attacker_ip), None)
        self.assertIsNotNone(matched)
        self.assertEqual(matched["rule_id"], "RULE-001")
        self.assertIn("Potential Suspicious Activity", matched["alert_name"])
        self.assertEqual(matched["status"], "OPEN")

    def test_alert_resolution(self):
        alert_id = database.create_alert(
            alert_name="Test Alert",
            risk_level="MEDIUM",
            source_ip="192.0.2.77",
            reason="Test detection reason",
            recommended_action="Review logs",
            data_origin="DEMO",
            is_demo=1,
        )
        self.login_admin()
        response = self.client.post(f"/api/alerts/{alert_id}/resolve")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["success"])

        alerts = database.get_alerts(status="RESOLVED", data_origin="DEMO")
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["resolved_by"], "admin")

    def test_alerts_filtering_search_and_api(self):
        database.create_alert("SQL Probe Alert", "HIGH", "198.51.100.5", "SQL pattern", "Review", data_origin="DEMO", is_demo=1)
        id_med = database.create_alert("Unusual Access Probe", "MEDIUM", "203.0.113.10", "Unusual agent", "Verify", data_origin="DEMO", is_demo=1)
        database.create_alert("Port Sweep", "LOW", "192.0.2.99", "Port probe", "Log", data_origin="DEMO", is_demo=1)

        self.login_admin()

        res_all = self.client.get("/api/alerts?data_origin=DEMO")
        self.assertEqual(res_all.status_code, 200)
        self.assertEqual(res_all.get_json()["total_count"], 3)

        database.resolve_alert(id_med, "admin")
        self.assertEqual(self.client.get("/api/alerts?data_origin=DEMO&status=RESOLVED").get_json()["total_count"], 1)
        self.assertEqual(self.client.get("/api/alerts?data_origin=DEMO&status=OPEN").get_json()["total_count"], 2)
        self.assertEqual(self.client.get("/api/alerts?data_origin=DEMO&risk_level=high").get_json()["total_count"], 1)
        self.assertEqual(self.client.get("/api/alerts?data_origin=DEMO&search=SQL").get_json()["total_count"], 1)

        res_html = self.client.get("/alerts?data_origin=DEMO")
        self.assertEqual(res_html.status_code, 200)
        self.assertIn(b"SQL Probe Alert", res_html.data)
        self.assertIn(b"Resolve Alert", res_html.data)

    def test_ip_activity_aggregation(self):
        ip = "203.0.113.50"
        database.log_security_event(ip, "PORT_PROBE", "BLOCKED", "LOW", endpoint="/service:22", data_origin="DEMO", is_demo=1)
        database.log_security_event(ip, "RESTRICTED_ACCESS", "BLOCKED", "HIGH", endpoint="/.env", data_origin="DEMO", is_demo=1)
        ip_list = database.get_ip_activity(data_origin="DEMO")
        target = next((item for item in ip_list if item["source_ip"] == ip), None)
        self.assertIsNotNone(target)
        self.assertEqual(target["total_events"], 2)
        self.assertEqual(target["ip_category"], "Documentation / Demo")

    def test_csv_export(self):
        database.log_security_event("192.0.2.1", "SUCCESSFUL_LOGIN", "SUCCESS", "LOW", endpoint="/login", data_origin="DEMO", is_demo=1)
        csv_events = reports.generate_events_csv(data_origin="DEMO")
        self.assertIn("Data Origin", csv_events)
        self.assertIn("192.0.2.1", csv_events)
        self.assertIn("DEMO", csv_events)

        database.create_alert("Test Alert", "LOW", "192.0.2.1", "Reason 1", "Action 1", data_origin="DEMO", is_demo=1)
        csv_alerts = reports.generate_alerts_csv(data_origin="DEMO")
        self.assertIn("Rule ID", csv_alerts)
        self.assertIn("Test Alert", csv_alerts)

    def test_pdf_export(self):
        database.seed_demo_data()
        pdf_bytes = reports.generate_executive_pdf(data_origin="DEMO")
        self.assertIsInstance(pdf_bytes, bytes)
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))

    def test_demo_mode_data_seed_and_clear_preserves_app(self):
        # Insert an APP record first
        database.log_security_event("127.0.0.1", "SUCCESSFUL_LOGIN", "SUCCESS", "LOW", endpoint="/login", username="admin", data_origin="APP", is_demo=0)
        database.seed_demo_data()
        stats_all = database.get_dashboard_stats(data_origin="ALL")
        self.assertGreater(stats_all["demo_events_total"], 15)
        self.assertEqual(stats_all["app_events_total"], 1)

        database.clear_demo_data()
        stats_after = database.get_dashboard_stats(data_origin="ALL")
        self.assertEqual(stats_after["demo_events_total"], 0)
        self.assertEqual(stats_after["app_events_total"], 1)


if __name__ == "__main__":
    unittest.main()
