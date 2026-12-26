"""
Comprehensive read-only/non-destructive audit of Mini SOC v2.0 against a COPY of database/soc.db.
Does NOT alter the real database or Windows security settings.
"""
import os
import re
import shutil
import sqlite3
import sys
import tempfile

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import database
import reports
from app import app

REAL_DB = os.path.join(BASE_DIR, "database", "soc.db")
fd, TMP_DB = tempfile.mkstemp(suffix=".db")
os.close(fd)
shutil.copy2(REAL_DB, TMP_DB)

try:
    database.DB_PATH = TMP_DB
    database.init_db()
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = True
    client = app.test_client()

    # Check exact rows for 183 and 246 (missing username check)
    conn = sqlite3.connect(TMP_DB)
    conn.row_factory = sqlite3.Row
    rows_4625 = [dict(r) for r in conn.execute(
        "SELECT id, username, source_ip, workstation, domain, logon_type, details FROM security_events WHERE data_origin='REAL' AND event_id=4625"
    ).fetchall()]
    print("REAL_4625_CHECK:")
    for r in rows_4625:
        print(" ", r["id"], "user=", repr(r["username"]), "ip=", repr(r["source_ip"]), "ws=", repr(r["workstation"]), "dom=", repr(r["domain"]), "type=", repr(r["logon_type"]))
    conn.close()

    # 1. Login + CSRF enforcement
    r_bad = client.post("/login", data={"username": "admin", "password": "admin123"})
    assert r_bad.status_code == 403, f"Expected 403 without CSRF, got {r_bad.status_code}"
    r = client.get("/login")
    assert r.status_code == 200
    csrf = re.search(r'name="csrf-token" content="([a-f0-9]+)"', r.data.decode()).group(1)
    r = client.post("/login", data={"username": "admin", "password": "admin123", "csrf_token": csrf}, follow_redirects=True)
    assert r.status_code == 200
    html_dash = r.data.decode()
    assert "Total Security Events" in html_dash and "Real Windows Log Events" in html_dash
    print("PASS [1] Login page + CSRF protection + Dashboard render")

    # 2. Dashboard counts strictly match DB across every mode
    for mode in ("REAL", "LIVE", "DEMO", "ALL"):
        s = client.get(f"/api/dashboard-stats?data_origin={mode}").get_json()
        _, ev_cnt = database.get_events(data_origin=mode, limit=5000)
        al_rows = database.get_alerts(data_origin=mode)
        assert s["total_events"] == ev_cnt, f"{mode}: {s['total_events']} != {ev_cnt}"
        assert s["total_threats"] == len(al_rows), f"{mode} alert count mismatch"
        print(f"PASS [2] Dashboard [{mode}]: events={s['total_events']}, failed={s['failed_logins']}, success={s['successful_logins']}, active_alerts={s['active_alerts']}, resolved={s['resolved_alerts']}")

    # 3. Security Events dark theme UI & no conflicting Bootstrap .table class
    r = client.get("/events?data_origin=REAL")
    assert r.status_code == 200
    ev_html = r.data.decode()
    assert 'class="soc-table"' in ev_html, "Missing soc-table class"
    assert 'class="table soc-table' not in ev_html, "Bootstrap .table white override still present!"
    assert "Not Available" in ev_html
    assert "Local / N/A" not in ev_html
    assert ev_html.count('id="event-row-') == 200
    print("PASS [3] /events dark theme UI (no Bootstrap .table conflict, 200 REAL rows, Not Available displayed)")

    # 4. Event ID categorization (4624, 4625, 4634)
    for eid, exp_type, exp_status, exp_cnt in [
        (4624, "SUCCESSFUL_LOGIN", "SUCCESS", 188),
        (4625, "FAILED_LOGIN", "FAILED", 7),
        (4634, "LOGOFF", "LOGOFF", 5),
    ]:
        data = client.get(f"/api/events?data_origin=REAL&event_id={eid}").get_json()
        assert data["total_count"] == exp_cnt, f"{eid}: {data['total_count']} != {exp_cnt}"
        assert all(e["event_type"] == exp_type and e["status"] == exp_status for e in data["events"])
    print("PASS [4] Event ID categorization verified (4624=188 SUCCESSFUL_LOGIN, 4625=7 FAILED_LOGIN, 4634=5 LOGOFF)")

    # 5. Event Details page
    eid_4625 = client.get("/api/events?data_origin=REAL&event_id=4625&limit=1").get_json()["events"][0]["id"]
    ed = client.get(f"/events/{eid_4625}")
    assert ed.status_code == 200
    ed_html = ed.data.decode()
    assert "Event Metadata" in ed_html and "Local / N/A" not in ed_html
    print(f"PASS [5] /events/{eid_4625} forensic detail page rendered cleanly")

    # 6. Threat Alerts page & Investigation (REAL 4625 rule-based alerts)
    al = client.get("/alerts?data_origin=REAL")
    assert al.status_code == 200
    al_html = al.data.decode()
    assert "Potential Suspicious Activity" in al_html
    assert "10.241.79.43" in al_html and "10.73.235.43" in al_html
    real_alerts = client.get("/api/alerts?data_origin=REAL").get_json()["alerts"]
    assert len(real_alerts) == 3
    for a in real_alerts:
        assert a["data_origin"] == "REAL"
        assert a["rule_id"] in ("RULE-001", "RULE-003")
        ad = client.get(f"/alerts/{a['id']}")
        assert ad.status_code == 200 and "Analyst Investigation" in ad.data.decode()
    print(f"PASS [6] /alerts & /alerts/<id> verified ({len(real_alerts)} REAL alerts strictly isolated)")

    # 7. IP Activity page (no DEMO leakage into REAL)
    ipr = client.get("/ip-monitoring?data_origin=REAL")
    assert ipr.status_code == 200
    ip_html = ipr.data.decode()
    assert "10.241.79.43" in ip_html and "Private" in ip_html
    assert "127.0.0.1" in ip_html and "Loopback" in ip_html
    assert "Not Available" in ip_html and "Local / N/A" not in ip_html
    assert "198.51.100.42" not in ip_html and "203.0.113.88" not in ip_html
    print("PASS [7] /ip-monitoring verified (Private/Loopback/Not Available, 0 DEMO leak)")

    # 8. Report Center + CSV & PDF exports (REAL, DEMO, APP, ALL)
    rep = client.get("/reports")
    assert rep.status_code == 200
    for origin in ("REAL", "DEMO", "APP", "ALL"):
        csv_ev = client.get(f"/reports/export/csv/events?data_origin={origin}").data.decode("utf-8")
        assert "Data Origin" in csv_ev and "Local / N/A" not in csv_ev
        if origin == "REAL":
            assert "10.241.79.43" in csv_ev and "198.51.100.42" not in csv_ev
            assert "Not Available" in csv_ev
        if origin == "DEMO":
            assert "198.51.100.42" in csv_ev and "10.241.79.43" not in csv_ev
        csv_al = client.get(f"/reports/export/csv/alerts?data_origin={origin}").data.decode("utf-8")
        assert "Data Origin" in csv_al and "Rule ID" in csv_al
        pdf = client.get(f"/reports/export/pdf?data_origin={origin}").data
        assert pdf.startswith(b"%PDF") and len(pdf) > 2000
    print("PASS [8] /reports + CSV (events & alerts) + PDF exports verified for REAL, DEMO, APP, ALL")

    # 9. Verify clear_demo_data() preserves REAL & APP records
    database.clear_demo_data()
    sa = database.get_dashboard_stats("ALL")
    assert sa["real_events_total"] == 200
    assert sa["demo_events_total"] == 0
    assert sa["app_events_total"] >= 21
    print("PASS [9] clear_demo_data() removes ONLY DEMO records; REAL (200) and APP preserved")

    # 10. Verify CSS dark theme contrast overrides exist in static/css/style.css
    css_res = client.get("/static/css/style.css")
    assert css_res.status_code == 200
    css = css_res.data.decode()
    assert "--bs-table-bg: #0f141f" in css
    assert ".text-muted" in css and "#94a3b8" in css
    print("PASS [10] Dark table CSS & muted text contrast overrides verified")

    print("=" * 64)
    print("ALL 10 AUDIT CHECKS PASSED AGAINST COPY OF REAL soc.db!")
    print("=" * 64)
finally:
    if os.path.exists(TMP_DB):
        os.remove(TMP_DB)
