import urllib.request
import urllib.parse
import http.cookiejar
import json
import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "database", "soc.db")

print("--- 1. CHECK SQLITE SECURITY_EVENTS TABLE DIRECTLY ---")
conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
cursor = conn.cursor()
cursor.execute("SELECT COUNT(*) FROM security_events")
db_event_count = cursor.fetchone()[0]
print(f"Total security events in SQLite database: {db_event_count}")
assert db_event_count > 0, "Security events table should contain records!"

sample_event = dict(cursor.execute("SELECT * FROM security_events LIMIT 1").fetchone())
print("Sample event row from DB:", sample_event)
conn.close()

print("\n--- 2. AUTHENTICATE HTTP CLIENT ---")
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

login_data = urllib.parse.urlencode({"username": "admin", "password": "admin123"}).encode()
res = opener.open("http://127.0.0.1:5000/login", data=login_data)
assert res.status == 200
print("[PASS] Authenticated successfully as admin.")

# Re-read DB count now that login event was recorded
conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()
cursor.execute("SELECT COUNT(*) FROM security_events")
db_event_count = cursor.fetchone()[0]
conn.close()
print(f"Current DB security events count after authentication: {db_event_count}")

print("\n--- 3. TEST /events HTML TABLE RENDERING ---")
res = opener.open("http://127.0.0.1:5000/events")
assert res.status == 200
html = res.read().decode("utf-8")

# Verify table presence
assert "Security Event Telemetry Stream" in html
assert "id=\"eventsMainTable\"" in html
assert "id=\"eventsTableBody\"" in html

# Verify required columns are in table header
headers = ["# ID", "Timestamp", "Username", "Source IP", "Event Type", "Risk", "Status", "Description &amp; Endpoint"]
for h in headers:
    assert h in html, f"Missing expected column header: {h}"
print(f"[PASS] All required headers present: {headers}")

# Count rendered table rows within tbody
tbody_content = html.split("<tbody id=\"eventsTableBody\">")[1].split("</tbody>")[0]
rendered_rows = tbody_content.count("<tr id=\"event-row-")
print(f"[PASS] Successfully rendered {rendered_rows} event rows in HTML table tbody.")
assert rendered_rows == db_event_count, f"Rendered row count ({rendered_rows}) must equal DB count ({db_event_count})"

# Verify sample event fields are visible in the rendered HTML
assert sample_event["source_ip"] in html
assert sample_event["event_type"] in html
assert sample_event["status"] in html
assert sample_event["risk_level"] in html
assert f"#{sample_event['id']}" in html
print(f"[PASS] Sample event #{sample_event['id']} verified in rendered HTML.")

print("\n--- 4. TEST /api/events JSON ENDPOINT ---")
res = opener.open("http://127.0.0.1:5000/api/events")
assert res.status == 200
api_data = json.loads(res.read().decode("utf-8"))
assert api_data["success"] == True
assert api_data["total_count"] == db_event_count
assert len(api_data["events"]) == db_event_count

# Verify required fields in all event records
for ev in api_data["events"]:
    assert "id" in ev
    assert "timestamp" in ev and ev["timestamp"]
    assert "username" in ev and ev["username"]
    assert "source_ip" in ev and ev["source_ip"]
    assert "event_type" in ev and ev["event_type"]
    assert "risk_level" in ev and ev["risk_level"] in ["HIGH", "MEDIUM", "LOW"]
    assert "status" in ev and ev["status"]
    assert "details" in ev and ev["details"]
print("[PASS] All event records contain: timestamp, username, source_ip, event_type, risk_level, status, details.")

print("\n--- 5. TEST FILTERS (RISK, EVENT TYPE, STATUS, CASE-INSENSITIVE) ---")
# Risk filter
res_high = opener.open("http://127.0.0.1:5000/api/events?risk_level=HIGH")
high_events = json.loads(res_high.read().decode("utf-8"))["events"]
assert len(high_events) > 0
assert all(e["risk_level"] == "HIGH" for e in high_events)

# Case-insensitive risk filter
res_high_lower = opener.open("http://127.0.0.1:5000/api/events?risk_level=high")
assert json.loads(res_high_lower.read().decode("utf-8"))["total_count"] == len(high_events)
print(f"[PASS] Risk filter 'HIGH' (and 'high') returned {len(high_events)} records.")

# Event type filter
res_failed_login = opener.open("http://127.0.0.1:5000/api/events?event_type=FAILED_LOGIN")
fl_events = json.loads(res_failed_login.read().decode("utf-8"))["events"]
assert len(fl_events) > 0
assert all(e["event_type"] == "FAILED_LOGIN" for e in fl_events)
print(f"[PASS] Event type filter 'FAILED_LOGIN' returned {len(fl_events)} records.")

# Status filter
res_blocked = opener.open("http://127.0.0.1:5000/api/events?status=BLOCKED")
bl_events = json.loads(res_blocked.read().decode("utf-8"))["events"]
assert len(bl_events) > 0
assert all(e["status"] == "BLOCKED" for e in bl_events)
print(f"[PASS] Status filter 'BLOCKED' returned {len(bl_events)} records.")

print("\n--- 6. TEST SEARCH FUNCTIONALITY ---")
# Search by username
res_search_user = opener.open("http://127.0.0.1:5000/api/events?search=admin")
admin_events = json.loads(res_search_user.read().decode("utf-8"))["events"]
assert len(admin_events) > 0
print(f"[PASS] Search for username 'admin' returned {len(admin_events)} records.")

# Search by IP
res_search_ip = opener.open("http://127.0.0.1:5000/api/events?search=198.51.100.42")
ip_events = json.loads(res_search_ip.read().decode("utf-8"))["events"]
assert len(ip_events) > 0
assert all("198.51.100.42" in e["source_ip"] or "198.51.100.42" in e["details"] for e in ip_events)
print(f"[PASS] Search for IP '198.51.100.42' returned {len(ip_events)} records.")

print("\n--- 7. TEST 'NO EVENTS FOUND' BEHAVIOR ---")
res_no_match = opener.open("http://127.0.0.1:5000/api/events?search=NONEXISTENT_QUERY_12345")
no_match_data = json.loads(res_no_match.read().decode("utf-8"))
assert no_match_data["total_count"] == 0
assert len(no_match_data["events"]) == 0

res_html_no_match = opener.open("http://127.0.0.1:5000/events?search=NONEXISTENT_QUERY_12345")
html_no_match = res_html_no_match.read().decode("utf-8")
assert "No Security Events Found" in html_no_match
tbody_no_match = html_no_match.split("<tbody id=\"eventsTableBody\">")[1].split("</tbody>")[0]
assert "<tr id=\"event-row-" not in tbody_no_match
print("[PASS] 'No Security Events Found' properly displayed when search yields 0 matches.")

print("\n--- 8. VERIFY DASHBOARD FUNCTIONS AND STATS PRESERVED ---")
res_dash = opener.open("http://127.0.0.1:5000/api/dashboard-stats")
dash = json.loads(res_dash.read().decode("utf-8"))
assert dash["total_events"] == db_event_count
assert "risk_distribution" in dash
assert "timeline" in dash
assert "recent_events" in dash
print(f"[PASS] Dashboard metrics preserved: Total Events = {dash['total_events']}.")

print("\n=======================================================")
print("ALL SECURITY EVENTS FIX VERIFICATION CHECKS PASSED 100%!")
print("=======================================================")
