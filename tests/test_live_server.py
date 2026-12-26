import urllib.request
import urllib.parse
import http.cookiejar
import json

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

# 1. Login page
res = opener.open('http://127.0.0.1:5000/login')
assert res.status == 200, f'Login page failed: {res.status}'
print('[PASS] GET /login -> 200 OK')

# 2. Authenticate
login_data = urllib.parse.urlencode({'username': 'admin', 'password': 'admin123'}).encode()
res = opener.open('http://127.0.0.1:5000/login', data=login_data)
assert res.status == 200
print('[PASS] POST /login -> Authenticated successfully')

# 3. Dashboard
res = opener.open('http://127.0.0.1:5000/dashboard')
assert res.status == 200
content = res.read().decode('utf-8')
assert 'MINI SOC' in content and 'Total Events' in content
print('[PASS] GET /dashboard -> 200 OK')

# 4. Dashboard Stats API
res = opener.open('http://127.0.0.1:5000/api/dashboard-stats')
stats = json.loads(res.read().decode('utf-8'))
assert 'total_events' in stats and 'risk_distribution' in stats
print(f'[PASS] GET /api/dashboard-stats -> Total Events: {stats["total_events"]}, Threats: {stats["total_threats"]}')

# 5. Security Events Page & API
res = opener.open('http://127.0.0.1:5000/events')
assert res.status == 200
res = opener.open('http://127.0.0.1:5000/api/events')
events_data = json.loads(res.read().decode('utf-8'))
assert 'events' in events_data
print(f'[PASS] GET /events & /api/events -> {events_data["total_count"]} events loaded')

# 6. Alerts Page & Triage
res = opener.open('http://127.0.0.1:5000/alerts')
assert res.status == 200
print('[PASS] GET /alerts -> 200 OK')

# 7. IP Monitoring Page & API
res = opener.open('http://127.0.0.1:5000/ip-monitoring')
assert res.status == 200
res = opener.open('http://127.0.0.1:5000/api/ip-activity')
ip_data = json.loads(res.read().decode('utf-8'))
assert len(ip_data) > 0
print(f'[PASS] GET /ip-monitoring & /api/ip-activity -> {len(ip_data)} distinct source IPs monitored')

# 8. Report Center & Exports
res = opener.open('http://127.0.0.1:5000/reports')
assert res.status == 200
csv_res = opener.open('http://127.0.0.1:5000/reports/export/csv/events')
assert b'Event ID' in csv_res.read()
print('[PASS] GET /reports/export/csv/events -> CSV generated successfully')

pdf_res = opener.open('http://127.0.0.1:5000/reports/export/pdf')
pdf_bytes = pdf_res.read()
assert pdf_bytes.startswith(b'%PDF')
print(f'[PASS] GET /reports/export/pdf -> Valid PDF report generated ({len(pdf_bytes)} bytes)')

# 9. Attack Simulation
sim_res = opener.open(urllib.request.Request('http://127.0.0.1:5000/api/demo/simulate-failed-login', data=b'', method='POST'))
sim_data = json.loads(sim_res.read().decode('utf-8'))
assert sim_data['success'] == True
print(f'[PASS] POST /api/demo/simulate-failed-login -> {sim_data["message"]}')

print('=============================================')
print('ALL LIVE HTTP ENDPOINT VERIFICATIONS PASSED 100%!')
print('=============================================')
