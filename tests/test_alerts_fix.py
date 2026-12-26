import urllib.request
import urllib.parse
import http.cookiejar
import json
import sqlite3
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "database", "soc.db")

print("--- 1. CHECK SQLITE ALERTS TABLE DIRECTLY ---")
conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
cursor = conn.cursor()
cursor.execute("SELECT COUNT(*) FROM alerts")
db_total_alerts = cursor.fetchone()[0]
cursor.execute("SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'")
db_open_alerts = cursor.fetchone()[0]
cursor.execute("SELECT COUNT(*) FROM alerts WHERE status = 'RESOLVED'")
db_resolved_alerts = cursor.fetchone()[0]
print(f"SQLite Records -> Total: {db_total_alerts}, Open: {db_open_alerts}, Resolved: {db_resolved_alerts}")
assert db_total_alerts > 0, "Alerts table should not be empty after seeding!"
first_alert = dict(cursor.execute("SELECT * FROM alerts LIMIT 1").fetchone())
print("Sample Alert row from DB:", first_alert)
conn.close()

print("\n--- 2. AUTHENTICATE HTTP CLIENT ---")
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

login_data = urllib.parse.urlencode({"username": "admin", "password": "admin123"}).encode()
res = opener.open("http://127.0.0.1:5000/login", data=login_data)
assert res.status == 200
print("[PASS] Admin logged in successfully.")

print("\n--- 3. TEST /api/alerts BACKEND API ---")
res = opener.open("http://127.0.0.1:5000/api/alerts")
api_data = json.loads(res.read().decode("utf-8"))
assert api_data["success"] == True
assert api_data["total_count"] == db_total_alerts
assert api_data["open_alerts"] == db_open_alerts
print(f"[PASS] /api/alerts returned {api_data['total_count']} alerts, matching DB count {db_total_alerts}.")

# Verify all required fields in alert objects
for a in api_data["alerts"]:
    assert "alert_name" in a and a["alert_name"]
    assert "source_ip" in a and a["source_ip"]
    assert "timestamp" in a and a["timestamp"]
    assert "risk_level" in a and a["risk_level"] in ["HIGH", "MEDIUM", "LOW"]
    assert "reason" in a and a["reason"]
    assert "status" in a and a["status"] in ["OPEN", "RESOLVED"]
print("[PASS] All alert records contain: alert_name, source_ip, timestamp, risk_level, reason, status.")

print("\n--- 4. TEST FRONTEND /alerts HTML TABLE RENDERING ---")
res = opener.open("http://127.0.0.1:5000/alerts")
html = res.read().decode("utf-8")
assert "Security Incident Alerts Console" in html
assert "alert-row-" in html
assert "Resolve Alert" in html
assert f"#{first_alert['id']}" in html
assert first_alert['source_ip'] in html
print(f"[PASS] /alerts HTML renders complete table rows with ID #{first_alert['id']}, IP {first_alert['source_ip']}, and Resolve Alert button.")

print("\n--- 5. TEST STATUS FILTERS (OPEN & RESOLVED, CASE-INSENSITIVE) ---")
res_open = opener.open("http://127.0.0.1:5000/api/alerts?status=OPEN")
open_data = json.loads(res_open.read().decode("utf-8"))
for a in open_data["alerts"]:
    assert a["status"] == "OPEN"

# Test lowercase 'open'
res_open_lower = opener.open("http://127.0.0.1:5000/api/alerts?status=open")
open_lower_data = json.loads(res_open_lower.read().decode("utf-8"))
assert open_lower_data["total_count"] == open_data["total_count"]
print(f"[PASS] Status filter 'OPEN' (and case-insensitive 'open') works. Found: {open_data['total_count']}.")

print("\n--- 6. TEST SEVERITY FILTERS (HIGH, MEDIUM, LOW, CASE-INSENSITIVE) ---")
res_high = opener.open("http://127.0.0.1:5000/api/alerts?risk_level=HIGH")
high_data = json.loads(res_high.read().decode("utf-8"))
for a in high_data["alerts"]:
    assert a["risk_level"] == "HIGH"

# Test lowercase 'high'
res_high_lower = opener.open("http://127.0.0.1:5000/api/alerts?risk_level=high")
assert json.loads(res_high_lower.read().decode("utf-8"))["total_count"] == high_data["total_count"]
print(f"[PASS] Severity filter 'HIGH' (and 'high') works. Found: {high_data['total_count']}.")

print("\n--- 7. TEST SEARCH FUNCTIONALITY ---")
search_term = first_alert["source_ip"]
res_search = opener.open(f"http://127.0.0.1:5000/api/alerts?search={urllib.parse.quote(search_term)}")
search_data = json.loads(res_search.read().decode("utf-8"))
assert search_data["total_count"] >= 1
assert any(a["source_ip"] == search_term for a in search_data["alerts"])
print(f"[PASS] Search for '{search_term}' returned matching records.")

print("\n--- 8. TEST RESOLVE ALERT BUTTON ENDPOINT ---")
target_id = first_alert["id"]
resolve_url = f"http://127.0.0.1:5000/api/alerts/{target_id}/resolve"
req = urllib.request.Request(resolve_url, data=b"", method="POST")
res_resolve = opener.open(req)
resolve_data = json.loads(res_resolve.read().decode("utf-8"))
assert resolve_data["success"] == True
print(f"[PASS] POST /api/alerts/{target_id}/resolve succeeded: {resolve_data['message']}")

# Verify that target alert is now RESOLVED in /api/alerts?status=RESOLVED
res_resolved_check = opener.open("http://127.0.0.1:5000/api/alerts?status=RESOLVED")
resolved_check_data = json.loads(res_resolved_check.read().decode("utf-8"))
assert any(a["id"] == target_id for a in resolved_check_data["alerts"])
print(f"[PASS] Alert #{target_id} is now verified as RESOLVED in the database and API.")

print("\n--- 9. VERIFY DASHBOARD ALERT COUNTS MATCH DATABASE ---")
res_dash = opener.open("http://127.0.0.1:5000/api/dashboard-stats")
dash_stats = json.loads(res_dash.read().decode("utf-8"))

conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()
cursor.execute("SELECT COUNT(*) FROM alerts")
fresh_total = cursor.fetchone()[0]
cursor.execute("SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'")
fresh_open = cursor.fetchone()[0]
cursor.execute("SELECT COUNT(*) FROM alerts WHERE status = 'RESOLVED'")
fresh_resolved = cursor.fetchone()[0]
conn.close()

assert dash_stats["total_threats"] == fresh_total
assert dash_stats["open_alerts"] == fresh_open
assert dash_stats["resolved_incidents"] == fresh_resolved
print(f"[PASS] Dashboard counts match DB perfectly: Total={fresh_total}, Open={fresh_open}, Resolved={fresh_resolved}.")

print("\n=======================================================")
print("ALL 10 THREAT ALERT INVESTIGATION & FIX CHECKS PASSED!")
print("=======================================================")
