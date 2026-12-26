"""
Mini SOC - Security Operations Center
Transparent Rule-Based Threat Detection Engine

Integrity & Evidence Principles:
- Evaluates REAL, APP, and DEMO events strictly SEPARATELY so data origins are never mixed.
- Every generated alert records its rule ID, factual evidence summary, linked event IDs,
  severity (LOW/MEDIUM/HIGH/CRITICAL), timestamp, and recommended defensive review steps.
- Clearly labels alerts as POTENTIAL suspicious activity — never claims a confirmed attack
  without sufficient corroborating evidence.
"""

from datetime import datetime, timedelta
import database

# Configurable Detection Thresholds
FAILED_LOGIN_THRESHOLD = 3            # Repeated failed logins (4625) from same IP within window
FAILED_LOGIN_CRITICAL_THRESHOLD = 10  # Elevated volume of failed logins
ACCOUNT_FAILURE_THRESHOLD = 4         # Repeated failures targeting same account
FAILED_THEN_SUCCESS_THRESHOLD = 3     # Failed logins followed by successful login
UNAUTHORIZED_ACCESS_THRESHOLD = 3     # Repeated 401/403 endpoint access attempts
RESTRICTED_ACCESS_THRESHOLD = 2       # Repeated probes against restricted paths
CORRELATION_WINDOW_MINUTES = 30
OFF_HOURS_START = 0                   # 00:00 local time
OFF_HOURS_END = 5                     # 05:00 local time

SCRIPTED_UA_MARKERS = ("customscript", "hydra", "nikto", "masscan", "sqlmap", "nmap")

RULE_CATALOG = {
    "RULE-001": {
        "name": "Potential Brute Force: Repeated Failed Logins (4625)",
        "description": "Triggers when 3 or more failed logon events originate from the same source IP within 30 minutes.",
        "default_severity": "HIGH",
    },
    "RULE-002": {
        "name": "Potential Credential Compromise: Failed Logins Followed by Success",
        "description": "Triggers when 3 or more failed logins are followed by a successful logon (4624) for the same account or IP within 30 minutes.",
        "default_severity": "CRITICAL",
    },
    "RULE-003": {
        "name": "Potential Account Targeting: Repeated Auth Failures (4625)",
        "description": "Triggers when the same username experiences 4 or more authentication failures within 30 minutes across multiple sources or local logons.",
        "default_severity": "HIGH",
    },
    "RULE-004": {
        "name": "Potential Unusual Login Activity",
        "description": "Flags off-hours logons (00:00-05:00 local time), RemoteInteractive (RDP Type 10) logons, or scripted client user-agents.",
        "default_severity": "MEDIUM",
    },
    "RULE-005": {
        "name": "Potential Scanning: Repeated Restricted-Resource Access",
        "description": "Triggers on 2 or more blocked requests targeting restricted paths (e.g., /.env, /admin/config.php, /etc/passwd).",
        "default_severity": "HIGH",
    },
    "RULE-006": {
        "name": "Potential Unauthorized Endpoint Enumeration",
        "description": "Triggers on 3 or more unauthorized access attempts to protected endpoints.",
        "default_severity": "MEDIUM",
    },
}


def _parse_ts(ts_str):
    if not ts_str:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(str(ts_str)[:19], fmt)
        except ValueError:
            continue
    return None


def _is_meaningful_ip(ip_str):
    return bool(ip_str) and str(ip_str).strip() not in ("", "-", "—", "Not Available", "Not Available", "N/A", "Unknown")


def _is_meaningful_user(username):
    return bool(username) and str(username).strip() not in ("", "—", "-", "Not Available", "Unknown", "None")


def _evaluate_origin_events(conn, origin):
    """Runs all transparent detection rules strictly within a single data_origin partition."""
    cursor = conn.cursor()
    is_demo = 1 if origin == "DEMO" else 0
    generated_ids = []

    cursor.execute("""
        SELECT * FROM security_events
        WHERE UPPER(data_origin) = ?
        ORDER BY timestamp ASC, id ASC
    """, (origin.upper(),))
    events = [dict(r) for r in cursor.fetchall()]

    if not events:
        return generated_ids

    window = timedelta(minutes=CORRELATION_WINDOW_MINUTES)

    failed_by_ip = {}
    failed_by_user = {}
    successes = []

    for ev in events:
        ev_type = (ev.get("event_type") or "").upper()
        ev_id = ev.get("event_id")
        is_failed = ev_type == "FAILED_LOGIN" or ev_id == 4625
        is_success = ev_type == "SUCCESSFUL_LOGIN" or ev_id == 4624

        if is_failed:
            ip = ev.get("source_ip") or "Not Available"
            if _is_meaningful_ip(ip):
                failed_by_ip.setdefault(ip, []).append(ev)
            user = ev.get("username") or ""
            if _is_meaningful_user(user):
                failed_by_user.setdefault(user.lower(), []).append(ev)

        if is_success:
            successes.append(ev)

    # RULE-001: Repeated Failed Login Attempts (per source IP)
    for ip, ev_list in failed_by_ip.items():
        best_cluster = []
        for idx, anchor in enumerate(ev_list):
            t_anchor = _parse_ts(anchor.get("timestamp"))
            if not t_anchor:
                continue
            cluster = [
                e for e in ev_list[idx:]
                if (_parse_ts(e.get("timestamp")) or t_anchor) - t_anchor <= window
            ]
            if len(cluster) > len(best_cluster):
                best_cluster = cluster

        if len(best_cluster) >= FAILED_LOGIN_THRESHOLD:
            count = len(best_cluster)
            severity = "CRITICAL" if count >= FAILED_LOGIN_CRITICAL_THRESHOLD else "HIGH"
            usernames = sorted({e.get("username") for e in best_cluster if _is_meaningful_user(e.get("username"))})
            rel_ids = [e["id"] for e in best_cluster]
            win_ids = sorted({e["event_id"] for e in best_cluster if e.get("event_id")})
            t_first = best_cluster[0].get("timestamp", "")
            t_last = best_cluster[-1].get("timestamp", "")
            evidence = (
                f"Source IP {ip} generated {count} failed logon event(s) "
                f"(Windows Event ID: {win_ids if win_ids else 'N/A'}) between {t_first} and {t_last} "
                f"within {CORRELATION_WINDOW_MINUTES} min. Account(s): "
                f"{', '.join(usernames) if usernames else 'Not recorded'}. Internal Event IDs: {rel_ids}."
            )
            reason = (
                f"[Potential Suspicious Activity - Not Confirmed Attack] "
                f"{count} failed login attempts from {ip} reached threshold ({FAILED_LOGIN_THRESHOLD}). "
                f"This pattern warrants analyst review and may indicate password guessing, "
                f"user mistyping credentials, or a misconfigured client/service."
            )
            alert_id = database.create_alert(
                alert_name="Potential Suspicious Activity: Repeated Failed Logins",
                risk_level=severity,
                source_ip=ip,
                reason=reason,
                recommended_action=(
                    "Verify whether the source IP belongs to an authorized user or service. "
                    "Review account lockout policies, enable MFA where supported, and only "
                    "block the source after verification."
                ),
                is_demo=is_demo,
                event_count=count,
                timestamp=t_last,
                rule_id="RULE-001",
                evidence=evidence,
                data_origin=origin,
                username=", ".join(usernames) if usernames else None,
                related_event_ids=rel_ids,
            )
            generated_ids.append(alert_id)

    # RULE-002: Multiple Failed Logins Followed by Successful Login
    flagged_success_pairs = set()
    for succ in successes:
        t_succ = _parse_ts(succ.get("timestamp"))
        if not t_succ:
            continue
        succ_ip = succ.get("source_ip") or "Not Available"
        succ_user = succ.get("username") or ""
        if not _is_meaningful_user(succ_user) and not _is_meaningful_ip(succ_ip):
            continue

        matching_fails = []
        for ev in events:
            is_failed = (ev.get("event_type") or "").upper() == "FAILED_LOGIN" or ev.get("event_id") == 4625
            if not is_failed:
                continue
            t_fail = _parse_ts(ev.get("timestamp"))
            if not t_fail or not (timedelta(0) <= (t_succ - t_fail) <= window):
                continue
            same_user = _is_meaningful_user(succ_user) and (ev.get("username") or "").lower() == succ_user.lower()
            same_ip = _is_meaningful_ip(succ_ip) and ev.get("source_ip") == succ_ip
            if same_user or same_ip:
                matching_fails.append(ev)

        if len(matching_fails) >= FAILED_THEN_SUCCESS_THRESHOLD:
            dedup_key = (succ_ip, succ_user.lower())
            if dedup_key in flagged_success_pairs:
                continue
            flagged_success_pairs.add(dedup_key)

            rel_ids = [e["id"] for e in matching_fails] + [succ["id"]]
            logon_type = succ.get("logon_type") or "N/A"
            severity = "CRITICAL" if (len(matching_fails) >= 5 or "10 -" in logon_type or "3 -" in logon_type) else "HIGH"
            evidence = (
                f"{len(matching_fails)} failed logon(s) ({[e['id'] for e in matching_fails]}) "
                f"occurred within {CORRELATION_WINDOW_MINUTES} min prior to successful logon "
                f"Event #{succ['id']} at {succ.get('timestamp')} (Logon Type: {logon_type}) "
                f"for account '{succ_user or 'Not Available'}' from {succ_ip}."
            )
            reason = (
                f"[Potential Suspicious Activity - Not Confirmed Attack] "
                f"A successful logon occurred after {len(matching_fails)} failed attempts "
                f"for '{succ_user or succ_ip}'. While legitimate users can recover after mistyping "
                f"a password, this sequence warrants priority verification."
            )
            alert_id = database.create_alert(
                alert_name="Potential Suspicious Activity: Failed Logins Followed by Success",
                risk_level=severity,
                source_ip=succ_ip,
                reason=reason,
                recommended_action=(
                    "Confirm with the account owner that the successful logon was authorized. "
                    "Review subsequent session activity and reset credentials if unrecognized."
                ),
                is_demo=is_demo,
                event_count=len(rel_ids),
                timestamp=succ.get("timestamp"),
                rule_id="RULE-002",
                evidence=evidence,
                data_origin=origin,
                username=succ_user if _is_meaningful_user(succ_user) else None,
                related_event_ids=rel_ids,
            )
            generated_ids.append(alert_id)

    # RULE-003: Repeated Account Authentication Failures
    for user_key, ev_list in failed_by_user.items():
        if len(ev_list) >= ACCOUNT_FAILURE_THRESHOLD:
            sources = sorted({e.get("source_ip") or "Not Available" for e in ev_list})
            if len(sources) > 1 or not _is_meaningful_ip(sources[0]):
                rel_ids = [e["id"] for e in ev_list]
                display_user = ev_list[-1].get("username") or user_key
                primary_ip = sources[0]
                t_first = ev_list[0].get("timestamp", "")
                t_last = ev_list[-1].get("timestamp", "")
                evidence = (
                    f"Account '{display_user}' recorded {len(ev_list)} failed logon event(s) "
                    f"between {t_first} and {t_last} from {len(sources)} source(s): {', '.join(sources)}. "
                    f"Event IDs: {rel_ids}."
                )
                reason = (
                    f"[Potential Suspicious Activity - Not Confirmed Attack] "
                    f"Repeated authentication failures ({len(ev_list)}) targeted account '{display_user}'. "
                    f"May reflect cached stale credentials, service misconfiguration, or unauthorized attempts."
                )
                alert_id = database.create_alert(
                    alert_name="Potential Suspicious Activity: Repeated Account Failures",
                    risk_level="HIGH",
                    source_ip=primary_ip,
                    reason=reason,
                    recommended_action=(
                        "Check for stale saved passwords on mapped drives or scheduled tasks, "
                        "and verify account status with the user."
                    ),
                    is_demo=is_demo,
                    event_count=len(ev_list),
                    timestamp=t_last,
                    rule_id="RULE-003",
                    evidence=evidence,
                    data_origin=origin,
                    username=display_user,
                    related_event_ids=rel_ids,
                )
                generated_ids.append(alert_id)

    # RULE-004: Unusual Login Activity (off-hours / RDP / scripted UA)
    for ev in events:
        ev_type = (ev.get("event_type") or "").upper()
        ev_id = ev.get("event_id")
        if ev_type not in ("SUSPICIOUS_LOGIN", "SUCCESSFUL_LOGIN") and ev_id != 4624:
            continue

        factors = []
        severity = "LOW"

        dt = _parse_ts(ev.get("timestamp"))
        if dt and OFF_HOURS_START <= dt.hour < OFF_HOURS_END:
            factors.append(f"off-hours timestamp ({ev.get('timestamp')}, 00:00-05:00 local time)")
            severity = "MEDIUM"

        ua = (ev.get("user_agent") or "").lower()
        if any(marker in ua for marker in SCRIPTED_UA_MARKERS):
            factors.append(f"scripted/automated client identifier ('{ev.get('user_agent')}')")
            severity = "MEDIUM"

        logon_type = ev.get("logon_type") or ""
        if logon_type.startswith("10 -") and ev.get("source_ip") not in ("127.0.0.1", "::1", "Not Available"):
            factors.append(f"RemoteInteractive (RDP Logon Type 10) from {ev.get('source_ip')}")
            if severity == "LOW":
                severity = "MEDIUM"

        if ev_type == "SUSPICIOUS_LOGIN" and not factors:
            factors.append("event explicitly tagged as anomalous authentication behavior")
            severity = "MEDIUM"

        if factors:
            ip = ev.get("source_ip") or "Not Available"
            user = ev.get("username") if _is_meaningful_user(ev.get("username")) else None
            evidence = (
                f"Event #{ev['id']} at {ev.get('timestamp')} (User: {user or 'Not Available'}, "
                f"Source: {ip}, Logon Type: {logon_type or 'N/A'}). Factor(s): "
                + "; ".join(factors) + "."
            )
            reason = (
                "[Potential Suspicious Activity - Not Confirmed Attack] "
                "Unusual login attribute(s) observed: " + "; ".join(factors) + ". "
                "Verify against normal user schedules before escalating."
            )
            alert_id = database.create_alert(
                alert_name="Potential Suspicious Activity: Unusual Login Pattern",
                risk_level=severity,
                source_ip=ip,
                reason=reason,
                recommended_action=(
                    "Confirm with the user whether this session was expected (e.g., late-night work or RDP). "
                    "Restrict RDP access to authorized networks/VPNs."
                ),
                is_demo=is_demo,
                event_count=1,
                timestamp=ev.get("timestamp"),
                rule_id="RULE-004",
                evidence=evidence,
                data_origin=origin,
                username=user,
                related_event_ids=[ev["id"]],
            )
            generated_ids.append(alert_id)

    # RULE-005: Repeated Restricted-Resource Access
    restricted_by_ip = {}
    for ev in events:
        if (ev.get("event_type") or "").upper() == "RESTRICTED_ACCESS":
            restricted_by_ip.setdefault(ev.get("source_ip") or "Not Available", []).append(ev)

    for ip, ev_list in restricted_by_ip.items():
        if len(ev_list) >= RESTRICTED_ACCESS_THRESHOLD:
            targets = sorted({e.get("endpoint") or "/" for e in ev_list})
            rel_ids = [e["id"] for e in ev_list]
            evidence = (
                f"{len(ev_list)} blocked request(s) from {ip} targeting restricted path(s): "
                f"{', '.join(targets[:6])}. Event IDs: {rel_ids}."
            )
            alert_id = database.create_alert(
                alert_name="Potential Suspicious Activity: Restricted-Resource Access",
                risk_level="HIGH",
                source_ip=ip,
                reason=(
                    f"[Potential Suspicious Activity - Not Confirmed Attack] "
                    f"{len(ev_list)} blocked attempts to access restricted paths from {ip}."
                ),
                recommended_action=(
                    "Verify sensitive files are not web-accessible and check server permissions."
                ),
                is_demo=is_demo,
                event_count=len(ev_list),
                timestamp=ev_list[-1].get("timestamp"),
                rule_id="RULE-005",
                evidence=evidence,
                data_origin=origin,
                related_event_ids=rel_ids,
            )
            generated_ids.append(alert_id)

    # RULE-006: Repeated Unauthorized Access Attempts
    unauth_by_ip = {}
    for ev in events:
        if (ev.get("event_type") or "").upper() == "UNAUTHORIZED_ACCESS":
            unauth_by_ip.setdefault(ev.get("source_ip") or "Not Available", []).append(ev)

    for ip, ev_list in unauth_by_ip.items():
        if len(ev_list) >= UNAUTHORIZED_ACCESS_THRESHOLD:
            targets = sorted({e.get("endpoint") or "/" for e in ev_list})
            rel_ids = [e["id"] for e in ev_list]
            evidence = (
                f"{len(ev_list)} unauthorized request(s) from {ip} against endpoint(s): "
                f"{', '.join(targets[:6])}. Event IDs: {rel_ids}."
            )
            alert_id = database.create_alert(
                alert_name="Potential Suspicious Activity: Repeated Unauthorized Access",
                risk_level="MEDIUM",
                source_ip=ip,
                reason=(
                    f"[Potential Suspicious Activity - Not Confirmed Attack] "
                    f"{len(ev_list)} denied attempts to access protected endpoints from {ip}."
                ),
                recommended_action=(
                    "Review API authentication tokens and access-control rules."
                ),
                is_demo=is_demo,
                event_count=len(ev_list),
                timestamp=ev_list[-1].get("timestamp"),
                rule_id="RULE-006",
                evidence=evidence,
                data_origin=origin,
                related_event_ids=rel_ids,
            )
            generated_ids.append(alert_id)

    return generated_ids


def evaluate_event(event_data):
    """Evaluates the data-origin partition containing a newly ingested event."""
    origin = event_data.get("data_origin")
    if not origin:
        origin = "DEMO" if event_data.get("is_demo") else "APP"
    return run_detection_engine(data_origin=origin)


def run_detection_engine(data_origin=None):
    """
    Runs rule-based correlation strictly partitioned by data_origin.
    When data_origin is None, evaluates REAL, APP, and DEMO independently.
    """
    conn = database.get_db_connection()
    generated = []
    origins = [data_origin.upper()] if data_origin else ["REAL", "APP", "DEMO"]
    for origin in origins:
        generated.extend(_evaluate_origin_events(conn, origin))
    conn.close()
    return generated
