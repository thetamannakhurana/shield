"""
SHIELD — Audit Logger
Persists all requests, alerts, blocked IPs, and audit actions to SQLite.
Retains logs for 3 months.
"""

import sqlite3
import os
from datetime import datetime, timezone, timedelta

IST = timezone(timedelta(hours=5, minutes=30))
def now_ist():
    return datetime.now(IST).strftime('%Y-%m-%dT%H:%M:%S')

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "logs", "alerts.db")

def _conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.execute("PRAGMA journal_mode=WAL")
    return con

def init_db():
    with _conn() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp        TEXT NOT NULL,
                src_ip           TEXT,
                method           TEXT,
                url              TEXT,
                attack_type      TEXT,
                severity         TEXT,
                confidence       REAL,
                description      TEXT,
                recommendation   TEXT,
                detection_method TEXT,
                why_flagged      TEXT DEFAULT '',
                mitigation       TEXT DEFAULT '',
                status           TEXT DEFAULT 'Pending',
                analyst_note     TEXT DEFAULT ''
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS traffic_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT NOT NULL,
                src_ip      TEXT,
                method      TEXT,
                url         TEXT,
                host        TEXT,
                flagged     INTEGER DEFAULT 0,
                attack_type TEXT DEFAULT 'clean',
                country     TEXT DEFAULT '',
                city        TEXT DEFAULT '',
                isp         TEXT DEFAULT '',
                flag        TEXT DEFAULT '🌐'
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ip          TEXT NOT NULL UNIQUE,
                timestamp   TEXT NOT NULL,
                reason      TEXT DEFAULT '',
                alert_id    INTEGER,
                blocked_by  TEXT DEFAULT 'analyst',
                active      INTEGER DEFAULT 1
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    TEXT NOT NULL,
                alert_id     INTEGER,
                action       TEXT,
                detail       TEXT DEFAULT '',
                performed_by TEXT DEFAULT 'analyst'
            )
        """)
        con.commit()
    _cleanup_old_logs()

def _cleanup_old_logs():
    """Remove logs older than 3 months."""
    cutoff = (datetime.now(IST) - timedelta(days=90)).strftime('%Y-%m-%dT%H:%M:%S')
    with _conn() as con:
        con.execute("DELETE FROM traffic_log WHERE timestamp < ?", (cutoff,))
        con.execute("DELETE FROM alerts WHERE timestamp < ? AND status != 'Pending'", (cutoff,))
        con.commit()

# ── Why flagged + mitigation generator ───────────────────────────────────────

WHY_MAP = {
    "sqli": "SQL metacharacters (quotes, SQL keywords like UNION/SELECT/OR) were detected in the request parameters. This pattern matches known SQL injection syntax used to manipulate database queries.",
    "xss":  "Script injection tags or JavaScript event handlers were found in the request. Attackers use these to execute malicious scripts in victims' browsers.",
    "path_traversal": "Directory traversal sequences (../) were detected in the file path parameter. This allows attackers to escape the web root and access system files.",
    "cmd_injection": "Shell command separators (;, |, &&) followed by system commands were detected. This allows attackers to execute arbitrary OS commands on the server.",
    "ssrf": "The request targets an internal IP address or cloud metadata endpoint. Attackers use this to make the server fetch internal resources on their behalf.",
    "log4shell": "The JNDI lookup pattern ${jndi:ldap://} was detected — this is the signature of CVE-2021-44228, a critical RCE vulnerability in Apache Log4j.",
    "jwt_tampering": "A JWT token with 'alg:none' or a tampered header was detected. Attackers use this to bypass signature verification and forge authentication tokens.",
    "sensitive_files": "A request was made for a known sensitive file (.env, .git, wp-config.php). These files often contain credentials, API keys, and database passwords.",
    "xxe": "XML External Entity declarations were found in the request body. Attackers use XXE to read local files or perform SSRF through the XML parser.",
    "open_redirect": "The redirect URL parameter points to an external domain. Attackers use this to redirect users to phishing pages while appearing to come from a trusted site.",
    "nosql_injection": "MongoDB query operators ($gt, $ne, $where) were detected in user input. This can bypass authentication or extract data from NoSQL databases.",
    "csrf": "A Cross-Site Request Forgery pattern was detected. Attackers trick authenticated users into making unintended requests.",
}

MITIGATION_MAP = {
    "sqli": "1. Use parameterized queries or prepared statements — never concatenate user input into SQL.\n2. Implement input validation and allowlisting.\n3. Apply principle of least privilege to DB accounts.\n4. Use a WAF rule to block SQL metacharacters in parameters.",
    "xss": "1. Encode all output before rendering in HTML (use htmlspecialchars or equivalent).\n2. Implement Content-Security-Policy (CSP) headers.\n3. Validate and sanitize all user input.\n4. Use HTTPOnly and Secure flags on cookies.",
    "path_traversal": "1. Validate file paths against an allowlist of permitted directories.\n2. Use realpath() to resolve the canonical path and verify it starts with the expected root.\n3. Never pass raw user input to file system functions.\n4. Run the web server with minimal file system permissions.",
    "cmd_injection": "1. Never pass user input to shell functions (system(), exec(), popen()).\n2. Use language-native APIs instead of shell commands.\n3. If shell is necessary, use argument arrays (not strings) and escape all input.\n4. Apply strict input validation — allowlist expected characters only.",
    "ssrf": "1. Maintain an allowlist of permitted external URLs/domains.\n2. Block requests to private IP ranges (10.x, 192.168.x, 172.16-31.x) and cloud metadata IPs.\n3. Disable unnecessary URL schemes (file://, gopher://, dict://).\n4. Use a DNS rebinding protection mechanism.",
    "log4shell": "1. IMMEDIATELY update Apache Log4j to version 2.17.1 or later.\n2. Set log4j2.formatMsgNoLookups=true as a short-term mitigation.\n3. Block outbound LDAP/RMI connections at the firewall.\n4. Scan all systems for vulnerable Log4j versions using available tools.",
    "jwt_tampering": "1. Explicitly specify and enforce the expected signing algorithm — never accept 'none'.\n2. Use asymmetric signing (RS256) instead of symmetric (HS256) where possible.\n3. Validate all JWT claims (iss, aud, exp) on every request.\n4. Rotate signing keys regularly.",
    "sensitive_files": "1. Block access to sensitive file patterns at the web server level (deny .env, .git, .htpasswd in nginx/apache config).\n2. Remove all debug, backup, and configuration files from the web root.\n3. Use .gitignore to prevent committing sensitive files.\n4. Run regular security scans to detect exposed files.",
    "xxe": "1. Disable external entity processing in all XML parsers (set FEATURE_EXTERNAL_GENERAL_ENTITIES to false).\n2. Use JSON instead of XML for APIs where possible.\n3. Validate and sanitize all XML input.\n4. Use a safe XML parsing library with secure defaults.",
    "open_redirect": "1. Maintain a server-side allowlist of permitted redirect destinations.\n2. Never use user-supplied input directly as a redirect URL.\n3. For internal redirects, use relative paths only.\n4. Display an interstitial warning page for any external redirects.",
    "nosql_injection": "1. Sanitize all user input — reject inputs containing $ or { characters for MongoDB.\n2. Use schema validation (e.g. Mongoose) to enforce expected data types.\n3. Never evaluate user input as a query operator.\n4. Apply principle of least privilege to database accounts.",
    "csrf": "1. Implement CSRF tokens on all state-changing requests.\n2. Validate the Origin and Referer headers.\n3. Use SameSite=Strict or SameSite=Lax cookie attribute.\n4. Require re-authentication for sensitive operations.",
}

def get_why_flagged(attack_type: str) -> str:
    return WHY_MAP.get(attack_type, "This request matched known attack signatures in the SHIELD rule engine.")

def get_mitigation(attack_type: str) -> str:
    return MITIGATION_MAP.get(attack_type, "Review the request and apply appropriate input validation and sanitization.")

# ── Core DB operations ────────────────────────────────────────────────────────

def save_alert(data: dict) -> int:
    attack_type = data.get("attack_type", "unknown")
    with _conn() as con:
        cur = con.execute("""
            INSERT INTO alerts
                (timestamp, src_ip, method, url, attack_type, severity,
                 confidence, description, recommendation, detection_method,
                 why_flagged, mitigation)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            now_ist(),
            data.get("src_ip", "unknown"),
            data.get("method", ""),
            data.get("url", ""),
            attack_type,
            data.get("severity", "MEDIUM"),
            data.get("confidence", 0.0),
            data.get("description", ""),
            data.get("recommendation", ""),
            data.get("detection_method", "rule"),
            get_why_flagged(attack_type),
            get_mitigation(attack_type),
        ))
        con.commit()
        return cur.lastrowid

def log_traffic(method: str, url: str, src_ip: str,
                flagged: bool = False, attack_type: str = "clean",
                geo: dict = None):
    try:
        host = url.split("/")[2] if "//" in url else url.split("/")[0]
    except Exception:
        host = ""
    geo = geo or {}
    with _conn() as con:
        con.execute("""
            INSERT INTO traffic_log
                (timestamp, src_ip, method, url, host, flagged, attack_type,
                 country, city, isp, flag)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """, (
            now_ist(), src_ip, method, url[:500], host,
            1 if flagged else 0, attack_type,
            geo.get("country", ""),
            geo.get("city", ""),
            geo.get("isp", ""),
            geo.get("flag", "🌐"),
        ))
        con.commit()

def get_traffic(limit: int = 200, attack_type: str = None,
                date_from: str = None, date_to: str = None) -> list:
    query  = "SELECT * FROM traffic_log WHERE 1=1"
    params = []
    if attack_type and attack_type != "all":
        query += " AND attack_type=?"
        params.append(attack_type)
    if date_from:
        query += " AND timestamp >= ?"
        params.append(date_from)
    if date_to:
        query += " AND timestamp <= ?"
        params.append(date_to + "T23:59:59")
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with _conn() as con:
        con.row_factory = sqlite3.Row
        return [dict(r) for r in con.execute(query, params).fetchall()]

def get_alerts(limit: int = 200, attack_type: str = None,
               severity: str = None, status: str = None,
               date_from: str = None) -> list:
    query  = "SELECT * FROM alerts WHERE 1=1"
    params = []
    if attack_type and attack_type != "all":
        query += " AND attack_type=?"
        params.append(attack_type)
    if severity and severity != "all":
        query += " AND severity=?"
        params.append(severity)
    if status and status != "all":
        query += " AND status=?"
        params.append(status)
    if date_from:
        query += " AND timestamp >= ?"
        params.append(date_from)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with _conn() as con:
        con.row_factory = sqlite3.Row
        return [dict(r) for r in con.execute(query, params).fetchall()]

def update_alert(alert_id: int, status: str, note: str = ""):
    with _conn() as con:
        con.execute(
            "UPDATE alerts SET status=?, analyst_note=? WHERE id=?",
            (status, note, alert_id))

        # Get alert info for audit detail
        row = con.execute("SELECT src_ip, attack_type, url FROM alerts WHERE id=?",
                           (alert_id,)).fetchone()
        detail = ""
        if row:
            detail = f"IP: {row[0]} | Attack: {row[1]} | URL: {row[2][:60]}"

        action_desc = {
            "Resolved": "Marked as resolved — threat investigated and closed",
            "Blocked":  "IP blocked — all future requests from this IP will be flagged",
            "Ignored":  "Alert dismissed — marked as non-threatening or false positive",
        }.get(status, f"Status changed to {status}")

        con.execute("""
            INSERT INTO audit_log (timestamp, alert_id, action, detail)
            VALUES (?, ?, ?, ?)
        """, (now_ist(), alert_id, action_desc, detail))

        # If blocking, add to blocked_ips table
        if status == "Blocked" and row:
            con.execute("""
                INSERT OR REPLACE INTO blocked_ips (ip, timestamp, reason, alert_id)
                VALUES (?, ?, ?, ?)
            """, (row[0], now_ist(),
                  f"Blocked after {row[1].upper()} attack detected", alert_id))

        con.commit()

# ── Blocked IPs ───────────────────────────────────────────────────────────────

def get_blocked_ips() -> list:
    with _conn() as con:
        con.row_factory = sqlite3.Row
        return [dict(r) for r in con.execute(
            "SELECT * FROM blocked_ips WHERE active=1 ORDER BY id DESC"
        ).fetchall()]

def unblock_ip(ip: str):
    with _conn() as con:
        con.execute("UPDATE blocked_ips SET active=0 WHERE ip=?", (ip,))
        con.execute("""
            INSERT INTO audit_log (timestamp, action, detail)
            VALUES (?, ?, ?)
        """, (now_ist(), "IP Unblocked", f"IP {ip} removed from blocklist"))
        con.commit()

def is_blocked(ip: str) -> bool:
    with _conn() as con:
        r = con.execute(
            "SELECT id FROM blocked_ips WHERE ip=? AND active=1", (ip,)
        ).fetchone()
        return r is not None

# ── Stats ──────────────────────────────────────────────────────────────────────

def get_stats() -> dict:
    with _conn() as con:
        total    = con.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        critical = con.execute("SELECT COUNT(*) FROM alerts WHERE severity='CRITICAL'").fetchone()[0]
        high     = con.execute("SELECT COUNT(*) FROM alerts WHERE severity='HIGH'").fetchone()[0]
        pending  = con.execute("SELECT COUNT(*) FROM alerts WHERE status='Pending'").fetchone()[0]
        blocked_count = con.execute("SELECT COUNT(*) FROM blocked_ips WHERE active=1").fetchone()[0]
        traffic_total = con.execute("SELECT COUNT(*) FROM traffic_log").fetchone()[0]
        clean    = con.execute("SELECT COUNT(*) FROM traffic_log WHERE flagged=0").fetchone()[0]
        avg_conf = con.execute("SELECT AVG(confidence) FROM alerts WHERE confidence>0").fetchone()[0] or 0

        by_type  = con.execute("""
            SELECT attack_type, COUNT(*) cnt FROM alerts
            GROUP BY attack_type ORDER BY cnt DESC
        """).fetchall()

        recent_7 = con.execute("""
            SELECT DATE(timestamp) day, COUNT(*) cnt FROM alerts
            WHERE timestamp >= DATE('now','-7 days')
            GROUP BY day ORDER BY day
        """).fetchall()

        top_hosts = con.execute("""
            SELECT host, COUNT(*) cnt FROM traffic_log
            WHERE host!='' GROUP BY host ORDER BY cnt DESC LIMIT 10
        """).fetchall()

    return {
        "total":          total,
        "critical":       critical,
        "high":           high,
        "pending":        pending,
        "blocked_count":  blocked_count,
        "traffic_total":  traffic_total,
        "clean":          clean,
        "avg_confidence": round(avg_conf, 1),
        "by_type":        [{"type": r[0], "count": r[1]} for r in by_type],
        "timeline":       [{"day": r[0], "count": r[1]} for r in recent_7],
        "top_hosts":      [{"host": r[0], "count": r[1]} for r in top_hosts],
    }

def get_audit_log(limit: int = 100) -> list:
    with _conn() as con:
        con.row_factory = sqlite3.Row
        return [dict(r) for r in con.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()]

init_db()
