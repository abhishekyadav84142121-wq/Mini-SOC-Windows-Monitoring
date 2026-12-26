"""Live HTTP smoke test for Mini SOC v2.0 (CSRF-enabled, read-only & non-destructive)."""
import http.cookiejar
import json
import re
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:5000"
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def get_html(path):
    res = opener.open(BASE + path)
    assert res.status == 200, f"GET {path} -> {res.status}"
    return res.read().decode("utf-8")


# 1. Login page & extract CSRF token
login_html = get_html("/login")
m = re.search(r'name="csrf-token" content="([a-f0-9]+)"', login_html)
assert m, "Missing CSRF token on /login"
csrf = m.group(1)
print("[PASS] GET /login -> 200 OK (CSRF token present)")

# 2. Authenticate with CSRF
login_data = urllib.parse.urlencode({
    "username": "admin",
    "password": "admin123",
    "csrf_token": csrf,
}).encode()
res = opener.open(BASE + "/login", data=login_data)
assert res.status == 200
dash_html = res.read().decode("utf-8")
assert "Total Security Events" in dash_html and "Real Windows Log Events" in dash_html
print("[PASS] POST /login -> 200 OK (Enterprise Dashboard loaded)")

# Refresh CSRF from dashboard
m2 = re.search(r'name="csrf-token" content="([a-f0-9]+)"', dash_html)
csrf = m2.group(1) if m2 else csrf

# 3. Verify all core pages render cleanly in REAL (LIVE) mode
for path, marker in [
    ("/dashboard", "Severity Distribution"),
    ("/events", "Security Event Records"),
    ("/alerts", "Rule-Based Alerts Console"),
    ("/ip-monitoring", "Source IP Activity Monitor"),
    ("/reports", "SOC Report Center"),
]:
    html = get_html(path)
    assert marker in html, f"Marker '{marker}' not found on {path}"
    print(f"[PASS] GET {path} -> 200 OK")

# 4. Verify mode separation via API
stats_live = json.loads(get_html("/api/dashboard-stats?data_origin=LIVE"))
stats_real = json.loads(get_html("/api/dashboard-stats?data_origin=REAL"))
stats_demo = json.loads(get_html("/api/dashboard-stats?data_origin=DEMO"))
print(f"[PASS] Origin Counts -> REAL Windows: {stats_real['total_events']}, LIVE (REAL+APP): {stats_live['total_events']}, DEMO: {stats_demo['total_events']}")
assert stats_real["total_events"] == stats_live["real_events_total"]
assert stats_demo["total_events"] == stats_live["demo_events_total"]

# 5. Verify Event Details page on an existing APP event
events_api = json.loads(get_html("/api/events?data_origin=APP&limit=1"))
assert events_api["events"], "Expected at least one APP login event"
eid = events_api["events"][0]["id"]
ed_html = get_html(f"/events/{eid}")
assert "Event Metadata" in ed_html
print(f"[PASS] GET /events/{eid} -> 200 OK (Event Details)")

# 6. Verify Alert Investigation page on an existing DEMO alert
alerts_api = json.loads(get_html("/api/alerts?data_origin=DEMO"))
assert alerts_api["alerts"], "Expected existing DEMO alerts"
aid = alerts_api["alerts"][0]["id"]
ad_html = get_html(f"/alerts/{aid}")
assert "Analyst Investigation" in ad_html
print(f"[PASS] GET /alerts/{aid} -> 200 OK (Alert Investigation)")

# 7. Verify IP Monitoring API classification
ips = json.loads(get_html("/api/ip-activity?data_origin=ALL"))
cats = {row["source_ip"]: row["ip_category"] for row in ips}
print(f"[PASS] IP classifications: {cats}")
assert cats.get("127.0.0.1") == "Loopback"

# 8. Test honest Windows Security Log collector endpoint (POST with CSRF)
req = urllib.request.Request(
    BASE + "/api/windows/collect",
    data=b"{}",
    method="POST",
    headers={"Content-Type": "application/json", "X-CSRF-Token": csrf},
)
win_res = opener.open(req)
win_json = json.loads(win_res.read().decode("utf-8"))
print(f"[HONEST RESULT] POST /api/windows/collect -> status={win_json['status']}, success={win_json['success']}, msg={win_json['message']}")

# 9. Verify CSV & PDF exports for REAL, DEMO, and ALL
for origin in ("REAL", "DEMO", "LIVE"):
    csv_bytes = opener.open(BASE + f"/reports/export/csv/events?data_origin={origin}").read()
    assert b"Data Origin" in csv_bytes
    pdf_bytes = opener.open(BASE + f"/reports/export/pdf?data_origin={origin}").read()
    assert pdf_bytes.startswith(b"%PDF")
print("[PASS] CSV & PDF exports verified for REAL, DEMO, and LIVE origins.")

print("=" * 60)
print("ALL LIVE v2.0 HTTP VERIFICATION CHECKS COMPLETED!")
print("=" * 60)
