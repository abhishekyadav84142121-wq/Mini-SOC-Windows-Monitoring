"""
Mini SOC - Security Operations Center
Read-Only Windows Security Event Log Collector (Event IDs: 4624, 4625, 4634)

Design & Integrity Guarantees:
- Strictly READ-ONLY: uses Windows built-in `wevtutil qe Security` XML query.
- Never modifies, clears, or writes to Windows Event Logs.
- Never collects, requests, or stores plaintext passwords or credential material.
- Deduplicates events using the unique Windows EventRecordID.
- Clearly reports errors (e.g. Access Denied when not elevated) without generating fake data.
- Compatible with Windows 10 / 11 using Python standard library only.
"""

import ctypes
import ipaddress
import logging
import os
import platform
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

logger = logging.getLogger("mini_soc.win_collector")
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("[%(asctime)s] %(levelname)s %(name)s: %(message)s"))
    logger.addHandler(handler)
logger.setLevel(logging.INFO)


def is_process_admin():
    """Returns True if the current Python process is running with Windows Administrator rights."""
    if platform.system() != "Windows":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_collector_diagnostics():
    """Returns non-sensitive execution-context metadata for troubleshooting."""
    return {
        "pid": os.getpid(),
        "is_admin": is_process_admin(),
        "platform": platform.platform(),
        "method": "wevtutil (read-only)",
    }

SUPPORTED_EVENT_IDS = (4624, 4625, 4634)

EVENT_ID_METADATA = {
    4624: {
        "event_type": "SUCCESSFUL_LOGIN",
        "status": "SUCCESS",
        "risk_level": "LOW",
        "title": "An account was successfully logged on",
    },
    4625: {
        "event_type": "FAILED_LOGIN",
        "status": "FAILED",
        "risk_level": "MEDIUM",
        "title": "An account failed to log on",
    },
    4634: {
        "event_type": "LOGOFF",
        "status": "LOGOFF",
        "risk_level": "LOW",
        "title": "An account was logged off",
    },
}

LOGON_TYPE_MAP = {
    "0": "0 - System",
    "2": "2 - Interactive (Local Console)",
    "3": "3 - Network (SMB/Share/Auth)",
    "4": "4 - Batch (Scheduled Task)",
    "5": "5 - Service",
    "7": "7 - Unlock (Workstation Unlock)",
    "8": "8 - NetworkCleartext",
    "9": "9 - NewCredentials (RunAs)",
    "10": "10 - RemoteInteractive (RDP)",
    "11": "11 - CachedInteractive",
}

FAILURE_SUBSTATUS_MAP = {
    "0xc0000064": "User name does not exist (0xC0000064)",
    "0xc000006a": "Incorrect password supplied (0xC000006A)",
    "0xc000006d": "Logon failure: unknown user name or bad password (0xC000006D)",
    "0xc000006e": "Account restriction prevented logon (0xC000006E)",
    "0xc000006f": "Logon outside authorized hours (0xC000006F)",
    "0xc0000070": "Unauthorized workstation (0xC0000070)",
    "0xc0000071": "Password expired (0xC0000071)",
    "0xc0000072": "Account currently disabled (0xC0000072)",
    "0xc0000193": "Account expired (0xC0000193)",
    "0xc0000224": "User must change password before logon (0xC0000224)",
    "0xc0000234": "Account is currently locked out (0xC0000234)",
}

# RFC 5737 documentation / synthetic demo IPv4 blocks
DEMO_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


MISSING_VALUE = "Not Available"


def normalize_ip(raw_ip):
    """Normalizes raw Windows Event Log IP string without fabricating values."""
    if not raw_ip:
        return MISSING_VALUE
    cleaned = str(raw_ip).strip()
    if cleaned in ("-", "—", "", "::", "0.0.0.0", "N/A", "Local / N/A", "Not Available", "null", "None", "Unknown"):
        return MISSING_VALUE
    # Normalize IPv4-mapped IPv6 addresses like ::ffff:192.168.1.5
    if cleaned.lower().startswith("::ffff:"):
        cleaned = cleaned[7:]
    return cleaned


def classify_ip(ip_str):
    """
    Accurately classifies an IP address using Python's stdlib `ipaddress` module.
    Never invents geolocation or claims an IP is malicious.
    """
    if not ip_str or str(ip_str).strip() in ("", "-", "—", "Not Available", "Local / N/A", "N/A", "Unknown"):
        return {
            "category": "Not Available",
            "badge_class": "ip-cat-local",
            "description": "Source IP address was not recorded in the event log",
            "is_demo_net": False,
        }

    cleaned = normalize_ip(ip_str)
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return {
            "category": "Non-IP / Unknown",
            "badge_class": "ip-cat-local",
            "description": "Unparseable or host-based identifier",
            "is_demo_net": False,
        }

    if addr.is_loopback:
        return {
            "category": "Loopback",
            "badge_class": "ip-cat-loopback",
            "description": "Localhost loopback interface (same host)",
            "is_demo_net": False,
        }

    if addr.version == 4 and any(addr in net for net in DEMO_NETWORKS):
        return {
            "category": "Documentation / Demo",
            "badge_class": "ip-cat-demo",
            "description": "RFC 5737 reserved documentation IP (synthetic demo)",
            "is_demo_net": True,
        }

    if addr.is_link_local:
        return {
            "category": "Link-Local",
            "badge_class": "ip-cat-private",
            "description": "Link-local address (single network segment)",
            "is_demo_net": False,
        }

    if addr.is_private:
        return {
            "category": "Private",
            "badge_class": "ip-cat-private",
            "description": "Private RFC 1918 / ULA internal network address",
            "is_demo_net": False,
        }

    if addr.is_multicast or addr.is_reserved or addr.is_unspecified:
        return {
            "category": "Reserved",
            "badge_class": "ip-cat-local",
            "description": "Reserved or special-purpose IP range",
            "is_demo_net": False,
        }

    return {
        "category": "Public",
        "badge_class": "ip-cat-public",
        "description": "Globally routable public IP (reputation unverified)",
        "is_demo_net": False,
    }


def _strip_ns(tag):
    """Strips XML namespace prefix from ElementTree tag."""
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _parse_system_time(raw_time):
    """Converts Windows Event SystemTime (UTC ISO-8601) to local 'YYYY-MM-DD HH:MM:SS'."""
    if not raw_time:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cleaned = raw_time.strip()
    try:
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        # Python 3.11+ handles variable fractional seconds, but trim to 6 digits for safety
        if "." in cleaned and "+" in cleaned:
            main, rest = cleaned.split(".", 1)
            frac, tz = rest.split("+", 1)
            cleaned = f"{main}.{frac[:6].ljust(6, '0')}+{tz}"
        elif "." in cleaned and "-" in cleaned[19:]:
            main, rest = cleaned.split(".", 1)
            frac, tz = rest.split("-", 1)
            cleaned = f"{main}.{frac[:6].ljust(6, '0')}-{tz}"
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return raw_time[:19].replace("T", " ")


def format_logon_type(raw_code):
    """Maps numeric Windows LogonType code to a human-readable description."""
    if raw_code is None or str(raw_code).strip() in ("", "-", "—", "N/A", "Not Available"):
        return MISSING_VALUE
    code = str(raw_code).strip()
    return LOGON_TYPE_MAP.get(code, f"Type {code}")


def _describe_failure(event_data):
    """Builds a factual failure explanation from Windows 4625 Status/SubStatus fields."""
    sub_status = (event_data.get("SubStatus") or "").strip().lower()
    status = (event_data.get("Status") or "").strip().lower()
    if sub_status in FAILURE_SUBSTATUS_MAP:
        return FAILURE_SUBSTATUS_MAP[sub_status]
    if status in FAILURE_SUBSTATUS_MAP:
        return FAILURE_SUBSTATUS_MAP[status]
    failure_reason = (event_data.get("FailureReason") or "").strip()
    if failure_reason and not failure_reason.startswith("%%"):
        return failure_reason
    if sub_status or status:
        return f"Logon rejected (Status: {status or 'N/A'}, SubStatus: {sub_status or 'N/A'})"
    return "Windows reported a failed logon attempt"


def parse_windows_event_xml(xml_text, collection_timestamp=None):
    """
    Parses XML output from `wevtutil qe Security /f:xml` into structured event dicts.
    Accepts either a single <Event> element or multiple concatenated <Event> elements.
    """
    if not xml_text or not xml_text.strip():
        return []

    if collection_timestamp is None:
        collection_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    wrapped = xml_text.lstrip("\ufeff").strip()
    # Strip any XML declaration lines before wrapping
    lines = [ln for ln in wrapped.splitlines() if not ln.lstrip().startswith("<?xml")]
    wrapped = "<Events>\n" + "\n".join(lines) + "\n</Events>"

    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError as exc:
        raise ValueError(f"Failed to parse Windows Event XML: {exc}") from exc

    parsed_events = []

    for event_el in root:
        if _strip_ns(event_el.tag) != "Event":
            continue

        system_el = None
        event_data_el = None
        for child in event_el:
            tag = _strip_ns(child.tag)
            if tag == "System":
                system_el = child
            elif tag == "EventData":
                event_data_el = child

        if system_el is None:
            continue

        sys_info = {}
        raw_time = None
        for child in system_el:
            tag = _strip_ns(child.tag)
            if tag == "TimeCreated":
                raw_time = child.attrib.get("SystemTime")
            elif tag == "Provider":
                sys_info["ProviderName"] = child.attrib.get("Name", "Microsoft-Windows-Security-Auditing")
            elif child.text:
                sys_info[tag] = child.text.strip()

        try:
            event_id = int(sys_info.get("EventID", 0))
        except (TypeError, ValueError):
            continue

        if event_id not in SUPPORTED_EVENT_IDS:
            continue

        record_id_raw = sys_info.get("EventRecordID")
        try:
            event_record_id = int(record_id_raw) if record_id_raw is not None else None
        except (TypeError, ValueError):
            event_record_id = None

        event_data = {}
        if event_data_el is not None:
            for data_el in event_data_el:
                if _strip_ns(data_el.tag) == "Data":
                    name = data_el.attrib.get("Name")
                    if name:
                        event_data[name] = (data_el.text or "").strip()

        meta = EVENT_ID_METADATA[event_id]
        timestamp = _parse_system_time(raw_time)
        computer_name = (sys_info.get("Computer") or "").strip() or MISSING_VALUE

        # Extract username safely (never read or store password material)
        raw_user = (event_data.get("TargetUserName") or event_data.get("SubjectUserName") or "").strip()
        raw_domain = (event_data.get("TargetDomainName") or event_data.get("SubjectDomainName") or "").strip()
        username = raw_user if raw_user and raw_user not in ("-", "—", "Unknown") else MISSING_VALUE
        domain = raw_domain if raw_domain and raw_domain not in ("-", "—", "Unknown") else MISSING_VALUE

        logon_type_raw = event_data.get("LogonType", "")
        logon_type = format_logon_type(logon_type_raw)

        source_ip = normalize_ip(event_data.get("IpAddress"))
        ws_raw = (event_data.get("WorkstationName") or "").strip()
        # Do NOT substitute System/Computer for missing client WorkstationName
        workstation = ws_raw if ws_raw and ws_raw not in ("-", "—") else MISSING_VALUE

        process_name = (event_data.get("ProcessName") or "").strip()
        auth_pkg = (event_data.get("AuthenticationPackageName") or event_data.get("LogonProcessName") or "").strip()

        domain_suffix = f" ({domain})" if domain != MISSING_VALUE else ""
        if event_id == 4624:
            details = (
                f"Windows Event 4624: Successful logon for '{username}'"
                f"{domain_suffix} via {logon_type}."
            )
            if auth_pkg and auth_pkg != "-":
                details += f" Auth package: {auth_pkg}."
        elif event_id == 4625:
            failure_desc = _describe_failure(event_data)
            details = (
                f"Windows Event 4625: Failed logon for '{username}'"
                f"{domain_suffix} via {logon_type}. Reason: {failure_desc}."
            )
        else:  # 4634
            details = (
                f"Windows Event 4634: Account '{username}'"
                f"{domain_suffix} logged off ({logon_type})."
            )

        parsed_events.append({
            "timestamp": timestamp,
            "event_record_id": event_record_id,
            "event_id": event_id,
            "username": username,
            "domain": domain,
            "logon_type": logon_type,
            "logon_type_code": logon_type_raw if logon_type_raw and logon_type_raw != "-" else None,
            "source_ip": source_ip,
            "workstation": workstation,
            "computer_name": computer_name,
            "event_type": meta["event_type"],
            "status": meta["status"],
            "risk_level": meta["risk_level"],
            "endpoint": f"Windows:{sys_info.get('Channel', 'Security')}",
            "user_agent": process_name if process_name and process_name != "-" else (sys_info.get("ProviderName") or MISSING_VALUE),
            "details": details,
            "source": "Windows Security Log",
            "data_origin": "REAL",
            "collection_timestamp": collection_timestamp,
            "is_demo": 0,
        })

    return parsed_events


def read_local_windows_security_logs(max_events=200):
    """
    Executes a strictly read-only query against the local Windows Security Event Log
    for Event IDs 4624, 4625, and 4634.

    Returns a dict:
      {
        "ok": bool,
        "status": "SUCCESS" | "ACCESS_DENIED" | "UNAVAILABLE" | "ERROR",
        "message": str,
        "error_detail": str,
        "events": list[dict],
        "collection_timestamp": str,
      }
    """
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    max_events = max(1, min(int(max_events or 200), 1000))
    diag = get_collector_diagnostics()

    logger.info(
        "Starting read-only Windows Security Log query | pid=%s is_admin=%s method=wevtutil max_events=%s",
        diag["pid"], diag["is_admin"], max_events,
    )

    if platform.system() != "Windows":
        return {
            "ok": False,
            "status": "UNAVAILABLE",
            "message": "Windows Security Event Log collection is only available on Windows hosts.",
            "error_detail": f"Detected operating system: {platform.system()}",
            "events": [],
            "collection_timestamp": now_str,
            "diagnostics": diag,
        }

    xpath_query = "*[System[(EventID=4624 or EventID=4625 or EventID=4634)]]"
    cmd = [
        "wevtutil",
        "qe",
        "Security",
        f"/q:{xpath_query}",
        f"/c:{max_events}",
        "/rd:true",
        "/f:xml",
    ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
            shell=False,
        )
    except FileNotFoundError:
        logger.error("wevtutil executable not found | pid=%s", diag["pid"])
        return {
            "ok": False,
            "status": "UNAVAILABLE",
            "message": "`wevtutil` utility was not found. Ensure Windows Event Log tools are available.",
            "error_detail": "FileNotFoundError executing wevtutil",
            "events": [],
            "collection_timestamp": now_str,
            "diagnostics": diag,
        }
    except subprocess.TimeoutExpired:
        logger.error("wevtutil query timed out | pid=%s", diag["pid"])
        return {
            "ok": False,
            "status": "ERROR",
            "message": "Reading Windows Security Event Log timed out after 25 seconds.",
            "error_detail": "subprocess.TimeoutExpired",
            "events": [],
            "collection_timestamp": now_str,
            "diagnostics": diag,
        }
    except Exception as exc:
        logger.error("Unexpected error running wevtutil | pid=%s err=%s", diag["pid"], type(exc).__name__)
        return {
            "ok": False,
            "status": "ERROR",
            "message": f"Unexpected error querying Windows Security Event Log: {exc}",
            "error_detail": str(exc),
            "events": [],
            "collection_timestamp": now_str,
            "diagnostics": diag,
        }

    diag["returncode"] = proc.returncode
    if proc.returncode != 0:
        err_text = (proc.stderr or proc.stdout or "").strip()
        sanitized_err = " ".join(err_text.splitlines())[:300]
        lower_err = err_text.lower()
        if "access is denied" in lower_err or "unauthorized" in lower_err or proc.returncode == 5:
            logger.warning(
                "ACCESS_DENIED reading Security log | pid=%s is_admin=%s rc=%s stderr=%s",
                diag["pid"], diag["is_admin"], proc.returncode, sanitized_err,
            )
            extra_hint = (
                f" (Current Flask server PID {diag['pid']} is running WITHOUT Administrator rights.)"
                if not diag["is_admin"]
                else f" (Current Flask server PID {diag['pid']} is elevated; check Windows Event Log policy/service.)"
            )
            return {
                "ok": False,
                "status": "ACCESS_DENIED",
                "message": (
                    "Access denied reading Windows Security Event Log."
                    f"{extra_hint} "
                    "Ensure only the Administrator Flask terminal is listening on port 5000, "
                    "or add your account to the 'Event Log Readers' group."
                ),
                "error_detail": f"pid={diag['pid']} is_admin={diag['is_admin']} rc={proc.returncode} | {err_text}",
                "events": [],
                "collection_timestamp": now_str,
                "diagnostics": diag,
            }
        logger.error(
            "wevtutil failed | pid=%s is_admin=%s rc=%s stderr=%s",
            diag["pid"], diag["is_admin"], proc.returncode, sanitized_err,
        )
        return {
            "ok": False,
            "status": "ERROR",
            "message": "Failed to query Windows Security Event Log.",
            "error_detail": f"pid={diag['pid']} is_admin={diag['is_admin']} rc={proc.returncode} | {err_text}",
            "events": [],
            "collection_timestamp": now_str,
            "diagnostics": diag,
        }

    raw_xml = proc.stdout or ""
    if not raw_xml.strip():
        logger.info("wevtutil returned 0 events | pid=%s is_admin=%s rc=0", diag["pid"], diag["is_admin"])
        return {
            "ok": True,
            "status": "SUCCESS",
            "message": "Windows Security Log queried successfully. No matching 4624/4625/4634 events were returned.",
            "error_detail": "",
            "events": [],
            "collection_timestamp": now_str,
            "diagnostics": diag,
        }

    try:
        events = parse_windows_event_xml(raw_xml, collection_timestamp=now_str)
    except ValueError as exc:
        logger.error("Failed parsing wevtutil XML | pid=%s err=%s", diag["pid"], exc)
        return {
            "ok": False,
            "status": "ERROR",
            "message": f"Windows Security Log returned unreadable XML data: {exc}",
            "error_detail": str(exc),
            "events": [],
            "collection_timestamp": now_str,
            "diagnostics": diag,
        }

    logger.info(
        "wevtutil collection succeeded | pid=%s is_admin=%s rc=0 parsed_events=%s",
        diag["pid"], diag["is_admin"], len(events),
    )
    return {
        "ok": True,
        "status": "SUCCESS",
        "message": f"Successfully read {len(events)} Windows Security Log event(s) (4624/4625/4634).",
        "error_detail": "",
        "events": events,
        "collection_timestamp": now_str,
        "diagnostics": diag,
    }
