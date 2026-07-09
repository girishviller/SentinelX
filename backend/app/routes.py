from datetime import datetime, timedelta, timezone
from functools import wraps
from secrets import token_urlsafe
import csv
import io

from flask import Blueprint, Response, g, jsonify, request
from mysql.connector import Error
from werkzeug.security import check_password_hash, generate_password_hash

from .db import execute, fetch_all, fetch_one
from .detection import analyze_email, analyze_traffic, analyze_website

api = Blueprint("api", __name__)


def token_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        token = header.removeprefix("Bearer ").strip()
        if not token:
            return jsonify({"error": "Authentication required"}), 401

        try:
            session = fetch_one(
                """
                SELECT users.id, users.name, users.email, users.role
                FROM access_tokens
                JOIN users ON users.id = access_tokens.user_id
                WHERE access_tokens.token = %s
                  AND access_tokens.expires_at > UTC_TIMESTAMP()
                """,
                (token,),
            )
        except Error as exc:
            return jsonify({"error": str(exc)}), 500

        if not session:
            return jsonify({"error": "Invalid or expired session"}), 401

        g.current_user = session
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    @token_required
    def wrapped(*args, **kwargs):
        if g.current_user["role"] != "Admin":
            return jsonify({"error": "Admin access required"}), 403
        return view(*args, **kwargs)

    return wrapped


def csv_response(filename, rows):
    output = io.StringIO()
    if rows:
        writer = csv.DictWriter(output, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@api.get("/health")
def health():
    return jsonify({"status": "ok", "service": "sentinelx-api"})


@api.post("/auth/login")
def login():
    payload = request.get_json(silent=True) or {}
    email = (payload.get("email") or "").strip().lower()
    password = payload.get("password") or ""

    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 400

    try:
        user = fetch_one(
            """
            SELECT id, name, email, role, password_hash, is_active
            FROM users
            WHERE email = %s
            """,
            (email,),
        )
        if not user or not user["is_active"] or not check_password_hash(user["password_hash"], password):
            return jsonify({"error": "Invalid login details"}), 401

        token = token_urlsafe(40)
        expires_at = datetime.now(timezone.utc) + timedelta(hours=8)
        execute(
            """
            INSERT INTO access_tokens (user_id, token, expires_at)
            VALUES (%s, %s, %s)
            """,
            (user["id"], token, expires_at.replace(tzinfo=None)),
        )

        return jsonify(
            {
                "token": token,
                "user": {
                    "id": user["id"],
                    "name": user["name"],
                    "email": user["email"],
                    "role": user["role"],
                },
            }
        )
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.post("/auth/logout")
@token_required
def logout():
    header = request.headers.get("Authorization", "")
    token = header.removeprefix("Bearer ").strip()
    try:
        execute("DELETE FROM access_tokens WHERE token = %s", (token,))
        return jsonify({"status": "logged_out"})
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.get("/auth/me")
@token_required
def me():
    return jsonify({"user": g.current_user})


@api.get("/dashboard")
@token_required
def dashboard():
    try:
        summary = fetch_one(
            """
            SELECT
                COUNT(*) AS total_alerts,
                CAST(COALESCE(SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END), 0) AS UNSIGNED) AS critical_alerts,
                CAST(COALESCE(SUM(CASE WHEN status = 'Open' THEN 1 ELSE 0 END), 0) AS UNSIGNED) AS open_alerts
            FROM alerts
            """
        )
        traffic = fetch_one("SELECT COUNT(*) AS total_events FROM traffic_logs")
        recent_alerts = fetch_all(
            """
            SELECT id, source_ip, destination_ip, attack_type, severity, status, created_at
            FROM alerts
            ORDER BY created_at DESC
            LIMIT 8
            """
        )
        recent_traffic = fetch_all(
            """
            SELECT id, source_ip, destination_ip, protocol, port, packet_size, request_count, created_at
            FROM traffic_logs
            ORDER BY created_at DESC
            LIMIT 8
            """
        )
        severity_breakdown = fetch_all(
            """
            SELECT severity AS name, COUNT(*) AS value
            FROM alerts
            GROUP BY severity
            ORDER BY FIELD(severity, 'Critical', 'High', 'Medium', 'Low')
            """
        )
        attack_breakdown = fetch_all(
            """
            SELECT attack_type AS name, COUNT(*) AS value
            FROM alerts
            GROUP BY attack_type
            ORDER BY value DESC
            LIMIT 6
            """
        )
        top_sources = fetch_all(
            """
            SELECT source_ip, COUNT(*) AS alert_count, MAX(severity) AS highest_severity
            FROM alerts
            GROUP BY source_ip
            ORDER BY alert_count DESC
            LIMIT 5
            """
        )
        block_count = fetch_one("SELECT COUNT(*) AS total FROM threat_blocklist")
        email_count = fetch_one("SELECT COUNT(*) AS total FROM email_scans")
        site_count = fetch_one("SELECT COUNT(*) AS total FROM website_scans")

        return jsonify(
            {
                "metrics": {
                    "total_alerts": summary["total_alerts"] or 0,
                    "critical_alerts": summary["critical_alerts"] or 0,
                    "open_alerts": summary["open_alerts"] or 0,
                    "total_events": traffic["total_events"] or 0,
                    "blocked_ips": block_count["total"] or 0,
                    "email_scans": email_count["total"] or 0,
                    "website_scans": site_count["total"] or 0,
                },
                "recent_alerts": recent_alerts,
                "recent_traffic": recent_traffic,
                "severity_breakdown": severity_breakdown,
                "attack_breakdown": attack_breakdown,
                "top_sources": top_sources,
            }
        )
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.get("/alerts")
@token_required
def alerts():
    status = request.args.get("status")
    severity = request.args.get("severity")
    search = request.args.get("search")
    filters = []
    params = []

    if status and status != "All":
        filters.append("status = %s")
        params.append(status)
    if severity and severity != "All":
        filters.append("severity = %s")
        params.append(severity)
    if search:
        filters.append("(source_ip LIKE %s OR destination_ip LIKE %s OR attack_type LIKE %s)")
        like = f"%{search}%"
        params.extend([like, like, like])

    where_clause = f"WHERE {' AND '.join(filters)}" if filters else ""
    try:
        rows = fetch_all(
            f"""
            SELECT id, traffic_log_id, source_ip, destination_ip, attack_type,
                   severity, score, status, description, created_at
            FROM alerts
            {where_clause}
            ORDER BY created_at DESC
            """,
            tuple(params),
        )
        return jsonify(rows)
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.patch("/alerts/<int:alert_id>/status")
@token_required
def update_alert_status(alert_id):
    payload = request.get_json(silent=True) or {}
    status = payload.get("status")
    allowed = {"Open", "Investigating", "Resolved"}
    if status not in allowed:
        return jsonify({"error": "Status must be Open, Investigating, or Resolved"}), 400

    try:
        execute("UPDATE alerts SET status = %s WHERE id = %s", (status, alert_id))
        alert = fetch_one(
            """
            SELECT id, traffic_log_id, source_ip, destination_ip, attack_type,
                   severity, score, status, description, created_at
            FROM alerts
            WHERE id = %s
            """,
            (alert_id,),
        )
        if not alert:
            return jsonify({"error": "Alert not found"}), 404
        return jsonify(alert)
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.get("/traffic")
@token_required
def traffic_logs():
    search = request.args.get("search")
    protocol = request.args.get("protocol")
    filters = []
    params = []

    if protocol and protocol != "All":
        filters.append("protocol = %s")
        params.append(protocol)
    if search:
        filters.append("(source_ip LIKE %s OR destination_ip LIKE %s OR payload_signature LIKE %s)")
        like = f"%{search}%"
        params.extend([like, like, like])

    where_clause = f"WHERE {' AND '.join(filters)}" if filters else ""
    try:
        rows = fetch_all(
            f"""
            SELECT id, source_ip, destination_ip, protocol, port, packet_size,
                   request_count, payload_signature, created_at
            FROM traffic_logs
            {where_clause}
            ORDER BY created_at DESC
            LIMIT 100
            """,
            tuple(params),
        )
        return jsonify(rows)
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.get("/reports/summary")
@token_required
def report_summary():
    try:
        by_status = fetch_all(
            """
            SELECT status AS name, COUNT(*) AS value
            FROM alerts
            GROUP BY status
            ORDER BY FIELD(status, 'Open', 'Investigating', 'Resolved')
            """
        )
        high_risk_ports = fetch_all(
            """
            SELECT port, COUNT(*) AS event_count
            FROM traffic_logs
            GROUP BY port
            ORDER BY event_count DESC
            LIMIT 8
            """
        )
        notes_count = fetch_one("SELECT COUNT(*) AS total FROM alert_notes")
        analyst_count = fetch_one("SELECT COUNT(*) AS total FROM users WHERE is_active = TRUE")
        email_risk = fetch_all(
            """
            SELECT classification AS name, COUNT(*) AS value
            FROM email_scans
            GROUP BY classification
            """
        )
        website_risk = fetch_all(
            """
            SELECT classification AS name, COUNT(*) AS value
            FROM website_scans
            GROUP BY classification
            """
        )
        return jsonify(
            {
                "alerts_by_status": by_status,
                "high_risk_ports": high_risk_ports,
                "notes_count": notes_count["total"] or 0,
                "active_users": analyst_count["total"] or 0,
                "email_risk": email_risk,
                "website_risk": website_risk,
            }
        )
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.get("/alerts/<int:alert_id>/notes")
@token_required
def get_alert_notes(alert_id):
    try:
        rows = fetch_all(
            """
            SELECT alert_notes.id, alert_notes.note, alert_notes.created_at,
                   users.name AS author, users.role AS author_role
            FROM alert_notes
            JOIN users ON users.id = alert_notes.user_id
            WHERE alert_notes.alert_id = %s
            ORDER BY alert_notes.created_at DESC
            """,
            (alert_id,),
        )
        return jsonify(rows)
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.post("/alerts/<int:alert_id>/notes")
@token_required
def add_alert_note(alert_id):
    payload = request.get_json(silent=True) or {}
    note = (payload.get("note") or "").strip()
    if not note:
        return jsonify({"error": "Note is required"}), 400
    try:
        note_id = execute(
            "INSERT INTO alert_notes (alert_id, user_id, note) VALUES (%s, %s, %s)",
            (alert_id, g.current_user["id"], note),
        )
        row = fetch_one(
            """
            SELECT alert_notes.id, alert_notes.note, alert_notes.created_at,
                   users.name AS author, users.role AS author_role
            FROM alert_notes
            JOIN users ON users.id = alert_notes.user_id
            WHERE alert_notes.id = %s
            """,
            (note_id,),
        )
        return jsonify(row), 201
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.get("/blocklist")
@token_required
def blocklist():
    try:
        rows = fetch_all(
            """
            SELECT threat_blocklist.id, threat_blocklist.ip_address, threat_blocklist.reason,
                   threat_blocklist.severity, threat_blocklist.created_at, users.name AS created_by
            FROM threat_blocklist
            JOIN users ON users.id = threat_blocklist.created_by
            ORDER BY threat_blocklist.created_at DESC
            """
        )
        return jsonify(rows)
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.post("/blocklist")
@token_required
def add_blocklist_entry():
    payload = request.get_json(silent=True) or {}
    ip_address = (payload.get("ip_address") or "").strip()
    reason = (payload.get("reason") or "").strip()
    severity = payload.get("severity") or "High"
    if not ip_address or not reason:
        return jsonify({"error": "IP address and reason are required"}), 400
    if severity not in {"Medium", "High", "Critical"}:
        return jsonify({"error": "Severity must be Medium, High, or Critical"}), 400
    try:
        entry_id = execute(
            """
            INSERT INTO threat_blocklist (ip_address, reason, severity, created_by)
            VALUES (%s, %s, %s, %s)
            """,
            (ip_address, reason, severity, g.current_user["id"]),
        )
        return jsonify(fetch_one("SELECT * FROM threat_blocklist WHERE id = %s", (entry_id,))), 201
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.delete("/blocklist/<int:entry_id>")
@admin_required
def delete_blocklist_entry(entry_id):
    try:
        execute("DELETE FROM threat_blocklist WHERE id = %s", (entry_id,))
        return jsonify({"status": "deleted"})
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.get("/users")
@admin_required
def users():
    try:
        rows = fetch_all(
            """
            SELECT id, name, email, role, is_active, created_at
            FROM users
            ORDER BY created_at DESC
            """
        )
        return jsonify(rows)
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.post("/users")
@admin_required
def create_user():
    payload = request.get_json(silent=True) or {}
    name = (payload.get("name") or "").strip()
    email = (payload.get("email") or "").strip().lower()
    password = payload.get("password") or ""
    role = payload.get("role") or "Analyst"
    if not name or not email or not password:
        return jsonify({"error": "Name, email, and password are required"}), 400
    if role not in {"Admin", "Analyst"}:
        return jsonify({"error": "Role must be Admin or Analyst"}), 400
    try:
        user_id = execute(
            """
            INSERT INTO users (name, email, password_hash, role)
            VALUES (%s, %s, %s, %s)
            """,
            (name, email, generate_password_hash(password), role),
        )
        return jsonify(fetch_one("SELECT id, name, email, role, is_active, created_at FROM users WHERE id = %s", (user_id,))), 201
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.patch("/users/<int:user_id>")
@admin_required
def update_user(user_id):
    payload = request.get_json(silent=True) or {}
    role = payload.get("role")
    is_active = payload.get("is_active")
    if role not in {"Admin", "Analyst"}:
        return jsonify({"error": "Role must be Admin or Analyst"}), 400
    try:
        execute("UPDATE users SET role = %s, is_active = %s WHERE id = %s", (role, bool(is_active), user_id))
        return jsonify(fetch_one("SELECT id, name, email, role, is_active, created_at FROM users WHERE id = %s", (user_id,)))
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.get("/exports/alerts.csv")
@token_required
def export_alerts():
    try:
        rows = fetch_all(
            """
            SELECT id, source_ip, destination_ip, attack_type, severity, score, status, description, created_at
            FROM alerts
            ORDER BY created_at DESC
            """
        )
        return csv_response("sentinelx-alerts.csv", rows)
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.get("/exports/traffic.csv")
@token_required
def export_traffic():
    try:
        rows = fetch_all(
            """
            SELECT id, source_ip, destination_ip, protocol, port, packet_size, request_count, payload_signature, created_at
            FROM traffic_logs
            ORDER BY created_at DESC
            """
        )
        return csv_response("sentinelx-traffic.csv", rows)
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.post("/email/analyze")
@token_required
def analyze_email_route():
    payload = request.get_json(silent=True) or {}
    subject = payload.get("subject", "")
    sender = payload.get("sender", "")
    body = payload.get("body", "")
    result = analyze_email(subject, sender, body)
    try:
        scan_id = execute(
            """
            INSERT INTO email_scans
                (subject, sender, body, classification, score, severity, signals)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                subject,
                sender,
                body,
                result["classification"],
                result["score"],
                result["severity"],
                ", ".join(result["signals"]),
            ),
        )
        return jsonify({"id": scan_id, **result}), 201
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.get("/email/scans")
@token_required
def email_scans():
    try:
        rows = fetch_all(
            """
            SELECT id, subject, sender, classification, score, severity, signals, created_at
            FROM email_scans
            ORDER BY created_at DESC
            LIMIT 50
            """
        )
        return jsonify(rows)
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.post("/website/analyze")
@token_required
def analyze_website_route():
    payload = request.get_json(silent=True) or {}
    url = payload.get("url", "")
    expected_domain = payload.get("expected_domain", "")
    result = analyze_website(url, expected_domain)
    try:
        scan_id = execute(
            """
            INSERT INTO website_scans
                (url, expected_domain, detected_domain, classification, score, severity, signals)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                url,
                expected_domain,
                result["domain"],
                result["classification"],
                result["score"],
                result["severity"],
                ", ".join(result["signals"]),
            ),
        )
        return jsonify({"id": scan_id, **result}), 201
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.get("/website/scans")
@token_required
def website_scans():
    try:
        rows = fetch_all(
            """
            SELECT id, url, expected_domain, detected_domain, classification, score, severity, signals, created_at
            FROM website_scans
            ORDER BY created_at DESC
            LIMIT 50
            """
        )
        return jsonify(rows)
    except Error as exc:
        return jsonify({"error": str(exc)}), 500


@api.post("/traffic")
@token_required
def create_traffic_log():
    payload = request.get_json(silent=True) or {}
    required = ["source_ip", "destination_ip", "protocol", "port", "packet_size", "request_count"]
    missing = [field for field in required if field not in payload]
    if missing:
        return jsonify({"error": f"Missing fields: {', '.join(missing)}"}), 400

    try:
        result = analyze_traffic(payload)
        blocked = fetch_one("SELECT * FROM threat_blocklist WHERE ip_address = %s", (payload["source_ip"],))
        if blocked:
            result = {
                **result,
                "is_intrusion": True,
                "score": 100,
                "severity": blocked["severity"],
                "attack_type": "Blocked Source",
                "description": f"source IP is blocklisted: {blocked['reason']}",
            }
        traffic_id = execute(
            """
            INSERT INTO traffic_logs
                (source_ip, destination_ip, protocol, port, packet_size, request_count, payload_signature)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                payload["source_ip"],
                payload["destination_ip"],
                payload["protocol"],
                int(payload["port"]),
                int(payload["packet_size"]),
                int(payload["request_count"]),
                payload.get("payload_signature", ""),
            ),
        )

        alert = None
        if result["is_intrusion"]:
            alert_id = execute(
                """
                INSERT INTO alerts
                    (traffic_log_id, source_ip, destination_ip, attack_type, severity, score, description)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    traffic_id,
                    payload["source_ip"],
                    payload["destination_ip"],
                    result["attack_type"],
                    result["severity"],
                    result["score"],
                    result["description"],
                ),
            )
            alert = fetch_one("SELECT * FROM alerts WHERE id = %s", (alert_id,))

        return jsonify({"traffic_log_id": traffic_id, "analysis": result, "alert": alert}), 201
    except (Error, ValueError) as exc:
        return jsonify({"error": str(exc)}), 500
