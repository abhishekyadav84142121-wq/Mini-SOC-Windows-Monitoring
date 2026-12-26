"""
Mini SOC - Windows Security Operations Center
Main Flask Application Server

Features:
- Real Mode (Windows Security Event Log 4624/4625/4634 + App Auth Log)
  kept strictly separate from Demo Mode (RFC 5737 synthetic events).
- Read-only Windows Event Log collection with honest status & error reporting.
- Event Details page & Alert Investigation/Resolution workflow.
- Rule-based threat detection with explicit evidence & neutral phrasing.
- CSRF protection, secure session cookies, hardened HTTP headers,
  and date-filtered CSV/PDF reports.
"""

import os
import secrets
from functools import wraps
from urllib.parse import urlparse

from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

import database
import detector
import reports
import win_log_collector

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))

# Hardened session cookie flags
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False  # Enable True behind HTTPS in production

VALID_MODES = ("LIVE", "REAL", "DEMO", "ALL")


def get_client_ip():
    """Extracts client IP safely."""
    if request.headers.get("X-Forwarded-For"):
        return request.headers["X-Forwarded-For"].split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


def get_csrf_token():
    """Generates or returns the active session CSRF token."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def get_active_mode():
    """
    Returns the active SOC view mode stored in session.
    - 'LIVE' (default "Real Mode"): Authentic Windows logs ('REAL') + App Auth logs ('APP'), NO Demo data.
    - 'REAL' : Strictly Windows Security Event Log records only.
    - 'DEMO' : Strictly synthetic RFC 5737 Demo records only.
    - 'ALL'  : Combined view where every record remains explicitly badged by origin.
    """
    mode = (session.get("soc_mode") or "LIVE").upper()
    return mode if mode in VALID_MODES else "LIVE"


def _is_safe_redirect(target):
    if not target:
        return False
    parsed = urlparse(target)
    return parsed.scheme == "" and parsed.netloc == "" and target.startswith("/")


@app.context_processor
def inject_globals():
    """Injects CSRF token, active SOC mode, collector diagnostics, and live Real/Demo counts into all templates."""
    counts = {"real_count": 0, "app_count": 0, "demo_count": 0, "status": "NOT_RUN", "last_success_at": None}
    try:
        counts = database.get_latest_collection_status()
    except Exception:
        pass
    return {
        "csrf_token": get_csrf_token,
        "soc_mode": get_active_mode(),
        "nav_counts": counts,
        "collector_diag": win_log_collector.get_collector_diagnostics(),
    }


@app.before_request
def csrf_protect():
    """Validates CSRF token on state-changing requests (POST/PUT/PATCH/DELETE)."""
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return
    if app.config.get("TESTING") and app.config.get("WTF_CSRF_ENABLED") is False:
        return
    session_token = session.get("csrf_token")
    submitted = (
        request.headers.get("X-CSRF-Token")
        or request.form.get("csrf_token")
        or (request.get_json(silent=True) or {}).get("csrf_token")
    )
    if not session_token or not submitted or not secrets.compare_digest(str(session_token), str(submitted)):
        if request.path.startswith("/api/"):
            return jsonify({"success": False, "message": "Invalid or missing CSRF token."}), 403
        abort(403, description="Invalid or missing CSRF token.")


def login_required(f):
    """Decorator to protect authenticated routes."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"success": False, "message": "Authentication required."}), 401
            flash("Authentication required. Please log in to access the SOC portal.", "warning")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated_function


@app.after_request
def add_security_headers(response):
    """Appends hardened HTTP security headers to all responses."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "same-origin"
    return response


# ---------------------------------------------------------
# AUTHENTICATION ROUTES
# ---------------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    """Handles admin authentication with real APP event logging."""
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    # Ensure CSRF token exists for the login form
    get_csrf_token()

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        client_ip = get_client_ip()
        user_agent = request.headers.get("User-Agent", "Unknown")

        user = database.verify_user(username, password)
        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session.setdefault("soc_mode", "LIVE")

            database.log_security_event(
                source_ip=client_ip,
                event_type="SUCCESSFUL_LOGIN",
                status="SUCCESS",
                risk_level="LOW",
                endpoint="/login",
                user_agent=user_agent,
                details=f"SOC console login succeeded for user '{username}'.",
                username=username,
                source="Mini SOC Auth Log",
                data_origin="APP",
                is_demo=0,
            )
            database.log_activity(
                user=username,
                action="ADMIN_LOGIN",
                details=f"User {username} authenticated to Mini SOC console.",
                ip_address=client_ip,
            )
            flash(f"Welcome back, {user['username']}. Access granted to SOC console.", "success")
            next_url = request.args.get("next") or request.form.get("next")
            if _is_safe_redirect(next_url):
                return redirect(next_url)
            return redirect(url_for("dashboard"))
        else:
            database.log_security_event(
                source_ip=client_ip,
                event_type="FAILED_LOGIN",
                status="FAILED",
                risk_level="MEDIUM",
                endpoint="/login",
                user_agent=user_agent,
                details=f"SOC console failed login attempt for username '{username}'.",
                username=username or "Unknown",
                source="Mini SOC Auth Log",
                data_origin="APP",
                is_demo=0,
            )
            detector.evaluate_event({
                "source_ip": client_ip,
                "event_type": "FAILED_LOGIN",
                "data_origin": "APP",
                "is_demo": 0,
            })
            database.log_activity(
                user="ANONYMOUS",
                action="FAILED_LOGIN_ATTEMPT",
                details=f"Invalid credentials submitted for user '{username}'.",
                ip_address=client_ip,
            )
            flash("Invalid credentials. Failed login event logged in Mini SOC Auth Log.", "danger")

    return render_template("login.html")


@app.route("/logout")
def logout():
    """Logs out analyst and clears session."""
    username = session.get("username", "admin")
    client_ip = get_client_ip()
    database.log_activity(
        user=username,
        action="ADMIN_LOGOUT",
        details="Analyst terminated session.",
        ip_address=client_ip,
    )
    session.clear()
    flash("Session terminated safely. You have logged out.", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------
# MODE SWITCHING (REAL vs DEMO vs ALL)
# ---------------------------------------------------------

@app.route("/mode/<mode>")
@login_required
def switch_mode(mode):
    """Switches the SOC dashboard view mode without mixing Real and Demo records."""
    chosen = (mode or "LIVE").strip().upper()
    if chosen not in VALID_MODES:
        chosen = "LIVE"
    session["soc_mode"] = chosen
    labels = {
        "LIVE": "Real Mode (Windows Security Logs + App Auth Logs — Demo Data hidden)",
        "REAL": "Windows Logs Only Mode (Event IDs 4624/4625/4634 strictly)",
        "DEMO": "Demo Mode (Synthetic RFC 5737 test records only)",
        "ALL": "Combined View (All origins shown, individually labeled)",
    }
    flash(f"Switched view to {labels[chosen]}.", "info")
    ref = request.referrer
    if ref:
        parsed = urlparse(ref)
        if parsed.path and parsed.path.startswith("/"):
            return redirect(parsed.path)
    return redirect(url_for("dashboard"))


@app.route("/api/mode", methods=["POST"])
@login_required
def api_switch_mode():
    data = request.get_json(silent=True) or request.form
    chosen = (data.get("mode") or "LIVE").strip().upper()
    if chosen not in VALID_MODES:
        return jsonify({"success": False, "message": "Invalid mode."}), 400
    session["soc_mode"] = chosen
    return jsonify({"success": True, "mode": chosen})


# ---------------------------------------------------------
# REAL WINDOWS SECURITY LOG COLLECTION (READ-ONLY)
# ---------------------------------------------------------

@app.route("/api/windows/collect", methods=["POST"])
@login_required
def api_collect_windows_logs():
    """
    Runs a strictly read-only query against local Windows Security Event Logs
    (Event IDs 4624, 4625, 4634). Stores unique events by EventRecordID.
    Never modifies Windows settings or fabricates events on error.
    """
    data = request.get_json(silent=True) or request.form
    try:
        max_events = int(data.get("max_events", 200))
    except (TypeError, ValueError):
        max_events = 200

    result = win_log_collector.read_local_windows_security_logs(max_events=max_events)
    username = session.get("username", "admin")
    client_ip = get_client_ip()

    if result["ok"]:
        inserted, skipped, _ = database.ingest_windows_events(result["events"])
        msg = (
            f"Collected {inserted} new Windows Security Log event(s); "
            f"skipped {skipped} duplicate(s) (read from {len(result['events'])} returned)."
        )
        database.record_collection_run(
            status="SUCCESS",
            message=msg,
            error_detail="",
            events_collected=inserted,
            duplicates_skipped=skipped,
            source_name="Windows Security Log",
            collection_timestamp=result["collection_timestamp"],
        )
        # Run transparent rule-based detection ONLY on REAL Windows events
        alerts_triggered = detector.run_detection_engine(data_origin="REAL") if inserted > 0 else []
        database.log_activity(
            user=username,
            action="WIN_LOG_COLLECT",
            details=msg,
            ip_address=client_ip,
        )
        return jsonify({
            "success": True,
            "status": "SUCCESS",
            "message": msg,
            "events_read": len(result["events"]),
            "inserted": inserted,
            "duplicates_skipped": skipped,
            "alerts_triggered": len(alerts_triggered),
            "diagnostics": result.get("diagnostics", win_log_collector.get_collector_diagnostics()),
            "collection_status": database.get_latest_collection_status(),
        })

    # Honest error reporting (e.g., Access Denied when not Administrator)
    database.record_collection_run(
        status=result["status"],
        message=result["message"],
        error_detail=result["error_detail"],
        events_collected=0,
        duplicates_skipped=0,
        source_name="Windows Security Log",
        collection_timestamp=result["collection_timestamp"],
    )
    database.log_activity(
        user=username,
        action="WIN_LOG_COLLECT_FAILED",
        details=f"{result['status']}: {result['error_detail'] or result['message']}",
        ip_address=client_ip,
    )
    return jsonify({
        "success": False,
        "status": result["status"],
        "message": result["message"],
        "error_detail": result["error_detail"],
        "diagnostics": result.get("diagnostics", win_log_collector.get_collector_diagnostics()),
        "collection_status": database.get_latest_collection_status(),
    }), 200


@app.route("/api/windows/status")
@login_required
def api_windows_status():
    """Returns the latest Windows Security Log collection status, diagnostics, and real/app/demo counts."""
    status_data = database.get_latest_collection_status()
    status_data["diagnostics"] = win_log_collector.get_collector_diagnostics()
    return jsonify(status_data)


# ---------------------------------------------------------
# DASHBOARD ROUTES
# ---------------------------------------------------------

@app.route("/")
@app.route("/dashboard")
@login_required
def dashboard():
    """Main Enterprise SOC Dashboard view."""
    mode = get_active_mode()
    stats = database.get_dashboard_stats(data_origin=mode)
    return render_template("dashboard.html", stats=stats, current_page="dashboard")


@app.route("/api/dashboard-stats")
@login_required
def api_dashboard_stats():
    """JSON API returning current SOC metrics scoped to requested or active mode."""
    origin = request.args.get("data_origin") or get_active_mode()
    stats = database.get_dashboard_stats(data_origin=origin)
    return jsonify(stats)


# ---------------------------------------------------------
# SECURITY EVENT MONITORING & DETAILS ROUTES
# ---------------------------------------------------------

@app.route("/events")
@login_required
def events():
    """Security events view with search, date range, username, event ID, severity, and origin filters."""
    risk_level = request.args.get("risk_level", "").strip()
    event_type = request.args.get("event_type", "").strip()
    status = request.args.get("status", "").strip()
    username = request.args.get("username", "").strip()
    event_id = request.args.get("event_id", "").strip()
    start_date = request.args.get("start_date", "").strip()
    end_date = request.args.get("end_date", "").strip()
    search = request.args.get("search", "").strip()
    origin_param = request.args.get("data_origin", "").strip().upper()
    data_origin = origin_param if origin_param in VALID_MODES else get_active_mode()

    events_list, total_count = database.get_events(
        risk_level=risk_level or None,
        event_type=event_type or None,
        status=status or None,
        username=username or None,
        event_id=event_id or None,
        start_date=start_date or None,
        end_date=end_date or None,
        data_origin=data_origin,
        search=search or None,
        limit=500,
    )

    stats = database.get_dashboard_stats(data_origin=data_origin)

    return render_template(
        "events.html",
        events=events_list,
        total_count=total_count,
        total_db_events=stats["total_events"],
        risk_level=risk_level,
        event_type=event_type,
        status=status,
        username=username,
        event_id=event_id,
        start_date=start_date,
        end_date=end_date,
        search=search,
        data_origin=data_origin,
        collection_status=stats["collection_status"],
        current_page="events",
    )


@app.route("/events/<int:event_id>")
@login_required
def event_detail(event_id):
    """Detailed forensic inspection view for a single security event."""
    ev = database.get_event_by_id(event_id)
    if not ev:
        flash(f"Security Event #{event_id} was not found.", "warning")
        return redirect(url_for("events"))
    return render_template("event_detail.html", event=ev, current_page="events")


@app.route("/api/events")
@login_required
def api_events():
    """JSON API returning security events with full enterprise filtering."""
    risk_level = request.args.get("risk_level", "").strip()
    event_type = request.args.get("event_type", "").strip()
    status = request.args.get("status", "").strip()
    username = request.args.get("username", "").strip()
    event_id = request.args.get("event_id", "").strip()
    start_date = request.args.get("start_date", "").strip()
    end_date = request.args.get("end_date", "").strip()
    search = request.args.get("search", "").strip()
    origin_param = request.args.get("data_origin", "").strip().upper()
    data_origin = origin_param if origin_param in VALID_MODES else get_active_mode()
    limit = min(int(request.args.get("limit", 500)), 2000)
    offset = max(int(request.args.get("offset", 0)), 0)

    events_list, total_count = database.get_events(
        risk_level=risk_level or None,
        event_type=event_type or None,
        status=status or None,
        username=username or None,
        event_id=event_id or None,
        start_date=start_date or None,
        end_date=end_date or None,
        data_origin=data_origin,
        search=search or None,
        limit=limit,
        offset=offset,
    )
    stats = database.get_dashboard_stats(data_origin=data_origin)
    return jsonify({
        "success": True,
        "events": events_list,
        "total_count": total_count,
        "total_db_events": stats["total_events"],
        "data_origin": data_origin,
    })


@app.route("/api/events/add", methods=["POST"])
@login_required
def api_add_event():
    """Explicit event ingestion API (defaults strictly to DEMO unless specified)."""
    data = request.get_json(silent=True) or request.form
    source_ip = (data.get("source_ip") or "192.0.2.55").strip()
    event_type = (data.get("event_type") or "FAILED_LOGIN").strip().upper()
    status = (data.get("status") or "FAILED").strip().upper()
    risk_level = (data.get("risk_level") or "MEDIUM").strip().upper()
    endpoint = (data.get("endpoint") or "/api/secure").strip()
    details = (data.get("details") or "Manually submitted security event.").strip()
    username = (data.get("username") or "").strip() or None
    is_demo = int(data.get("is_demo", 1))
    data_origin = "DEMO" if is_demo else "APP"

    event_id = database.log_security_event(
        source_ip=source_ip,
        event_type=event_type,
        status=status,
        risk_level=risk_level,
        endpoint=endpoint,
        details=details,
        username=username,
        data_origin=data_origin,
        is_demo=is_demo,
    )
    alerts_triggered = detector.evaluate_event({
        "source_ip": source_ip,
        "event_type": event_type,
        "data_origin": data_origin,
        "is_demo": is_demo,
    })
    return jsonify({
        "success": True,
        "event_id": event_id,
        "alerts_triggered": alerts_triggered,
    })


# ---------------------------------------------------------
# ALERTS MANAGEMENT & INVESTIGATION ROUTES
# ---------------------------------------------------------

@app.route("/alerts")
@login_required
def alerts():
    """Rule-based alert triage & investigation queue."""
    status = request.args.get("status", "").strip()
    risk_level = request.args.get("risk_level", "").strip()
    rule_id = request.args.get("rule_id", "").strip()
    search = request.args.get("search", "").strip()
    origin_param = request.args.get("data_origin", "").strip().upper()
    data_origin = origin_param if origin_param in VALID_MODES else get_active_mode()

    alerts_list = database.get_alerts(
        status=status or None,
        risk_level=risk_level or None,
        rule_id=rule_id or None,
        data_origin=data_origin,
        search=search or None,
    )
    stats = database.get_dashboard_stats(data_origin=data_origin)

    return render_template(
        "alerts.html",
        alerts=alerts_list,
        status=status,
        risk_level=risk_level,
        rule_id=rule_id,
        search=search,
        data_origin=data_origin,
        total_alerts=stats["total_threats"],
        open_alerts=stats["active_alerts"],
        resolved_count=stats["resolved_alerts"],
        high_risk_alerts=stats["high_risk_alerts"],
        rule_catalog=detector.RULE_CATALOG,
        current_page="alerts",
    )


@app.route("/alerts/<int:alert_id>")
@login_required
def alert_detail(alert_id):
    """Alert investigation & resolution workflow view."""
    alert = database.get_alert_by_id(alert_id)
    if not alert:
        flash(f"Alert #{alert_id} was not found.", "warning")
        return redirect(url_for("alerts"))
    rule_info = detector.RULE_CATALOG.get(alert.get("rule_id") or "")
    return render_template(
        "alert_detail.html",
        alert=alert,
        rule_info=rule_info,
        current_page="alerts",
    )


@app.route("/api/alerts")
@login_required
def api_alerts():
    """JSON API returning rule-based alerts with origin separation."""
    status = request.args.get("status", "").strip()
    risk_level = request.args.get("risk_level", "").strip()
    rule_id = request.args.get("rule_id", "").strip()
    search = request.args.get("search", "").strip()
    origin_param = request.args.get("data_origin", "").strip().upper()
    data_origin = origin_param if origin_param in VALID_MODES else get_active_mode()

    alerts_list = database.get_alerts(
        status=status or None,
        risk_level=risk_level or None,
        rule_id=rule_id or None,
        data_origin=data_origin,
        search=search or None,
    )
    stats = database.get_dashboard_stats(data_origin=data_origin)

    return jsonify({
        "success": True,
        "alerts": alerts_list,
        "total_count": len(alerts_list),
        "total_threats": stats["total_threats"],
        "open_alerts": stats["active_alerts"],
        "resolved_count": stats["resolved_alerts"],
        "high_risk_alerts": stats["high_risk_alerts"],
        "data_origin": data_origin,
    })


@app.route("/api/alerts/<int:alert_id>/status", methods=["POST"])
@login_required
def api_update_alert_status(alert_id):
    """Updates alert workflow state (OPEN -> INVESTIGATING -> RESOLVED) with analyst notes."""
    data = request.get_json(silent=True) or request.form
    new_status = (data.get("status") or "").strip().upper()
    notes = data.get("notes")
    if new_status not in ("OPEN", "INVESTIGATING", "RESOLVED"):
        return jsonify({"success": False, "message": "Invalid status. Use OPEN, INVESTIGATING, or RESOLVED."}), 400

    username = session.get("username", "admin")
    ok = database.update_alert_status(alert_id, new_status, analyst=username, notes=notes)
    if not ok:
        return jsonify({"success": False, "message": "Alert not found."}), 404

    database.log_activity(
        user=username,
        action=f"ALERT_{new_status}",
        details=f"Alert #{alert_id} set to {new_status} by {username}." + (f" Note: {notes[:80]}" if notes else ""),
        ip_address=get_client_ip(),
    )
    stats = database.get_dashboard_stats(data_origin=get_active_mode())
    return jsonify({
        "success": True,
        "message": f"Alert #{alert_id} updated to {new_status}.",
        "alert_id": alert_id,
        "status": new_status,
        "open_alerts": stats["active_alerts"],
        "resolved_count": stats["resolved_alerts"],
        "total_threats": stats["total_threats"],
        "updated_by": username,
    })


@app.route("/api/alerts/<int:alert_id>/resolve", methods=["POST"])
@login_required
def api_resolve_alert(alert_id):
    """Marks an alert as resolved (preserved endpoint for backwards compatibility)."""
    data = request.get_json(silent=True) or request.form
    notes = data.get("notes") if data else None
    username = session.get("username", "admin")
    success = database.resolve_alert(alert_id, resolved_by=username, notes=notes)

    if success:
        database.log_activity(
            user=username,
            action="RESOLVE_ALERT",
            details=f"Alert #{alert_id} marked as RESOLVED by analyst {username}.",
            ip_address=get_client_ip(),
        )
        stats = database.get_dashboard_stats(data_origin=get_active_mode())
        return jsonify({
            "success": True,
            "message": f"Alert #{alert_id} marked as RESOLVED.",
            "alert_id": alert_id,
            "open_alerts": stats["active_alerts"],
            "resolved_count": stats["resolved_alerts"],
            "total_threats": stats["total_threats"],
            "resolved_by": username,
        })
    return jsonify({"success": False, "message": "Alert not found."}), 404


# ---------------------------------------------------------
# IP ACTIVITY MONITORING ROUTES
# ---------------------------------------------------------

@app.route("/ip-monitoring")
@login_required
def ip_monitoring():
    """IP activity view with stdlib private/loopback/public classification."""
    origin_param = request.args.get("data_origin", "").strip().upper()
    data_origin = origin_param if origin_param in VALID_MODES else get_active_mode()
    ip_data = database.get_ip_activity(data_origin=data_origin)
    return render_template(
        "ip_monitoring.html",
        ip_data=ip_data,
        data_origin=data_origin,
        current_page="ip_monitoring",
    )


@app.route("/api/ip-activity")
@login_required
def api_ip_activity():
    """JSON API for IP activity aggregates."""
    origin_param = request.args.get("data_origin", "").strip().upper()
    data_origin = origin_param if origin_param in VALID_MODES else get_active_mode()
    return jsonify(database.get_ip_activity(data_origin=data_origin))


# ---------------------------------------------------------
# REPORT GENERATION ROUTES
# ---------------------------------------------------------

@app.route("/reports")
@login_required
def reports_page():
    """Reports configuration and download portal."""
    mode = get_active_mode()
    stats = database.get_dashboard_stats(data_origin=mode)
    return render_template("reports.html", stats=stats, data_origin=mode, current_page="reports")


@app.route("/reports/export/csv/events")
@login_required
def export_events_csv():
    """Streams CSV file of security events labeled by Real / App / Demo origin."""
    risk_level = request.args.get("risk_level") or None
    event_type = request.args.get("event_type") or None
    status = request.args.get("status") or None
    search = request.args.get("search") or None
    username = request.args.get("username") or None
    event_id = request.args.get("event_id") or None
    start_date = request.args.get("start_date") or None
    end_date = request.args.get("end_date") or None
    origin_param = (request.args.get("data_origin") or "").strip().upper()
    data_origin = origin_param if origin_param in VALID_MODES else get_active_mode()

    csv_data = reports.generate_events_csv(
        risk_level=risk_level,
        event_type=event_type,
        status=status,
        search=search,
        username=username,
        event_id=event_id,
        start_date=start_date,
        end_date=end_date,
        data_origin=data_origin,
    )
    database.log_activity(
        user=session.get("username", "admin"),
        action="EXPORT_CSV_EVENTS",
        details=f"Exported security events CSV (Origin={data_origin}, Range={start_date or 'ALL'}..{end_date or 'ALL'}).",
        ip_address=get_client_ip(),
    )
    filename = f"mini_soc_events_{data_origin.lower()}.csv"
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename={filename}"},
    )


@app.route("/reports/export/csv/alerts")
@login_required
def export_alerts_csv():
    """Streams CSV file of rule-based security alerts."""
    status = request.args.get("status") or None
    risk_level = request.args.get("risk_level") or None
    rule_id = request.args.get("rule_id") or None
    search = request.args.get("search") or None
    origin_param = (request.args.get("data_origin") or "").strip().upper()
    data_origin = origin_param if origin_param in VALID_MODES else get_active_mode()

    csv_data = reports.generate_alerts_csv(
        status=status,
        risk_level=risk_level,
        rule_id=rule_id,
        data_origin=data_origin,
        search=search,
    )
    database.log_activity(
        user=session.get("username", "admin"),
        action="EXPORT_CSV_ALERTS",
        details=f"Exported alerts CSV (Origin={data_origin}).",
        ip_address=get_client_ip(),
    )
    filename = f"mini_soc_alerts_{data_origin.lower()}.csv"
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename={filename}"},
    )


@app.route("/reports/export/pdf")
@login_required
def export_executive_pdf():
    """Generates and downloads the PDF report clearly labeled Real or Demo."""
    origin_param = (request.args.get("data_origin") or "").strip().upper()
    data_origin = origin_param if origin_param in VALID_MODES else get_active_mode()
    start_date = request.args.get("start_date") or None
    end_date = request.args.get("end_date") or None
    risk_level = request.args.get("risk_level") or None

    pdf_bytes = reports.generate_executive_pdf(
        data_origin=data_origin,
        start_date=start_date,
        end_date=end_date,
        risk_level=risk_level,
    )
    database.log_activity(
        user=session.get("username", "admin"),
        action="EXPORT_PDF_REPORT",
        details=f"Generated PDF report (Origin={data_origin}, Range={start_date or 'ALL'}..{end_date or 'ALL'}).",
        ip_address=get_client_ip(),
    )
    filename = f"Mini_SOC_Report_{data_origin.lower()}.pdf"
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment;filename={filename}"},
    )


# ---------------------------------------------------------
# DEMO MODE CONTROLS (Strictly isolated from REAL/APP data)
# ---------------------------------------------------------

@app.route("/api/demo/generate", methods=["POST"])
@login_required
def api_demo_generate():
    """Explicitly loads labeled synthetic DEMO data (RFC 5737) without touching Real/App records."""
    database.seed_demo_data()
    session["soc_mode"] = "DEMO"
    return jsonify({
        "success": True,
        "message": "Synthetic DEMO DATA loaded (labeled RFC 5737 events). Switched view to Demo Mode.",
    })


@app.route("/api/demo/simulate-failed-login", methods=["POST"])
@login_required
def api_demo_simulate_failed_login():
    """Simulates 4 failed login DEMO events (never labeled as Real Windows data)."""
    target_ip = "198.51.100.42"
    user_agent = "DEMO-AuthSim/1.0 (Synthetic)"

    for i in range(4):
        database.log_security_event(
            source_ip=target_ip,
            event_type="FAILED_LOGIN",
            status="FAILED",
            risk_level="HIGH",
            endpoint="/login",
            user_agent=user_agent,
            details=f"[DEMO DATA] Simulated failed logon attempt {i+1} for account 'demo_admin'.",
            username="demo_admin",
            event_id=4625,
            logon_type=win_log_collector.format_logon_type("3"),
            workstation="DEMO-WS-01",
            source="Synthetic Demo Generator",
            data_origin="DEMO",
            is_demo=1,
        )

    detector.run_detection_engine(data_origin="DEMO")
    database.log_activity(
        user=session.get("username", "admin"),
        action="SIMULATE_DEMO_LOGIN_FAILURE",
        details=f"[DEMO DATA] Generated 4 synthetic 4625 events from RFC 5737 IP {target_ip}.",
        ip_address=get_client_ip(),
    )
    session["soc_mode"] = "DEMO"
    return jsonify({
        "success": True,
        "message": f"[DEMO DATA] Simulated 4 failed login events from {target_ip}. Demo alert evaluated.",
    })


@app.route("/api/demo/clear", methods=["POST"])
@login_required
def api_demo_clear():
    """Deletes ONLY DEMO records. Never removes REAL Windows or APP records."""
    deleted_events, deleted_alerts = database.clear_demo_data()
    return jsonify({
        "success": True,
        "message": f"Cleared {deleted_events} DEMO event(s) and {deleted_alerts} DEMO alert(s). Real/App data untouched.",
    })


# ---------------------------------------------------------
# APPLICATION ENTRYPOINT
# ---------------------------------------------------------

if __name__ == "__main__":
    import socket
    database.init_db()
    stats = database.get_dashboard_stats(data_origin="ALL")
    diag = win_log_collector.get_collector_diagnostics()

    # Detect if another server is already bound to 127.0.0.1:5000 (prevents Windows SO_REUSEADDR shadowing)
    port_in_use = False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        port_in_use = sock.connect_ex(("127.0.0.1", 5000)) == 0

    print("=" * 68)
    print(" MINI SOC - WINDOWS SECURITY OPERATIONS CENTER IS ONLINE")
    print(" Console URL: http://127.0.0.1:5000")
    print(" Admin Login: admin / admin123")
    print(f" Process PID: {diag['pid']} | Administrator: {'YES' if diag['is_admin'] else 'NO'} | Collector: {diag['method']}")
    if port_in_use:
        print(" [WARNING] Another process is ALREADY listening on 127.0.0.1:5000!")
        print("           Stop the older python.exe process so browser requests reach this PID.")
    print(f" DB Counts -> REAL Windows: {stats['real_events_total']} | APP Auth: {stats['app_events_total']} | DEMO: {stats['demo_events_total']}")
    print(" Note: No fake events are auto-injected on startup.")
    print("=" * 68)
    app.run(host="127.0.0.1", port=5000, debug=False)
