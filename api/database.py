import sqlite3
import os
from datetime import datetime

DB_PATH = "data/threat_detection.db"


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    os.makedirs("data", exist_ok=True)
    conn = get_conn()
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS employees (
            employee_id       TEXT PRIMARY KEY,
            name              TEXT NOT NULL,
            department        TEXT NOT NULL,
            role_level        INTEGER NOT NULL,
            tenure_months     INTEGER NOT NULL,
            remote_worker     INTEGER NOT NULL,
            performance_score REAL NOT NULL,
            prior_warnings    INTEGER NOT NULL,
            email             TEXT NOT NULL,
            password          TEXT NOT NULL,
            behavior_profile  TEXT NOT NULL DEFAULT 'normal_user',
            suspended         INTEGER NOT NULL DEFAULT 0
        )
    """)

    # Summary-level ML feature logs (one row per employee per day)
    c.execute("""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id                          INTEGER PRIMARY KEY AUTOINCREMENT,
            employee_id                 TEXT NOT NULL,
            timestamp                   TEXT NOT NULL,
            login_count                 INTEGER,
            after_hours_login_ratio     REAL,
            weekend_login               INTEGER,
            failed_login_attempts       INTEGER,
            new_device_login            INTEGER,
            new_location_login          INTEGER,
            files_accessed              INTEGER,
            sensitive_files_accessed    INTEGER,
            bulk_download_mb            REAL,
            usb_usage                   INTEGER,
            cloud_upload_mb             REAL,
            unusual_file_time           INTEGER,
            emails_sent                 INTEGER,
            external_emails             INTEGER,
            attachment_count            INTEGER,
            large_attachment_flag       INTEGER,
            new_external_contact        INTEGER,
            login_deviation_score       REAL,
            file_access_deviation_score REAL,
            email_deviation_score       REAL,
            risk_score_rolling_7d       REAL,
            risk_prediction             INTEGER,
            FOREIGN KEY (employee_id) REFERENCES employees(employee_id)
        )
    """)

    # Action-level logs (individual events: file_access, usb_copy, etc.)
    c.execute("""
        CREATE TABLE IF NOT EXISTS action_logs (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            employee_id   TEXT NOT NULL,
            timestamp     TEXT NOT NULL,
            action        TEXT NOT NULL,
            resource      TEXT NOT NULL,
            resource_dept TEXT NOT NULL,
            is_violation  INTEGER NOT NULL DEFAULT 0,
            risk_weight   REAL NOT NULL DEFAULT 0.0,
            FOREIGN KEY (employee_id) REFERENCES employees(employee_id)
        )
    """)

    # Internal email inbox
    c.execute("""
        CREATE TABLE IF NOT EXISTS emails (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            from_id     TEXT NOT NULL,
            to_id       TEXT NOT NULL,
            from_name   TEXT,
            to_name     TEXT,
            subject     TEXT,
            body        TEXT,
            attachment  TEXT DEFAULT '',
            timestamp   TEXT,
            read        INTEGER DEFAULT 0
        )
    """)

    # Security events — attack detection log
    c.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            employee_id  TEXT,
            event_type   TEXT NOT NULL,
            detail       TEXT,
            query        TEXT,
            severity     TEXT DEFAULT 'medium',
            timestamp    TEXT NOT NULL,
            FOREIGN KEY (employee_id) REFERENCES employees(employee_id)
        )
    """)

    conn.commit()
    conn.close()


def clear_employees():
    conn = get_conn()
    conn.execute("DELETE FROM emails")
    conn.execute("DELETE FROM action_logs")
    conn.execute("DELETE FROM activity_logs")
    conn.execute("DELETE FROM employees")
    conn.commit()
    conn.close()


def insert_employee(emp: dict):
    conn = get_conn()
    conn.execute("""
        INSERT OR REPLACE INTO employees
        (employee_id, name, department, role_level, tenure_months,
         remote_worker, performance_score, prior_warnings, email, password, behavior_profile)
        VALUES (:employee_id, :name, :department, :role_level, :tenure_months,
                :remote_worker, :performance_score, :prior_warnings, :email, :password, :behavior_profile)
    """, emp)
    conn.commit()
    conn.close()


def insert_activity_log(log: dict):
    conn = get_conn()
    conn.execute("""
        INSERT INTO activity_logs
        (employee_id, timestamp, login_count, after_hours_login_ratio,
         weekend_login, failed_login_attempts, new_device_login, new_location_login,
         files_accessed, sensitive_files_accessed, bulk_download_mb, usb_usage,
         cloud_upload_mb, unusual_file_time, emails_sent, external_emails,
         attachment_count, large_attachment_flag, new_external_contact,
         login_deviation_score, file_access_deviation_score, email_deviation_score,
         risk_score_rolling_7d, risk_prediction)
        VALUES
        (:employee_id, :timestamp, :login_count, :after_hours_login_ratio,
         :weekend_login, :failed_login_attempts, :new_device_login, :new_location_login,
         :files_accessed, :sensitive_files_accessed, :bulk_download_mb, :usb_usage,
         :cloud_upload_mb, :unusual_file_time, :emails_sent, :external_emails,
         :attachment_count, :large_attachment_flag, :new_external_contact,
         :login_deviation_score, :file_access_deviation_score, :email_deviation_score,
         :risk_score_rolling_7d, :risk_prediction)
    """, log)
    conn.commit()
    conn.close()


def insert_action_logs_bulk(logs: list[dict]):
    if not logs:
        return
    conn = get_conn()
    conn.executemany("""
        INSERT INTO action_logs
        (employee_id, timestamp, action, resource, resource_dept, is_violation, risk_weight)
        VALUES (:employee_id, :timestamp, :action, :resource, :resource_dept, :is_violation, :risk_weight)
    """, logs)
    conn.commit()
    conn.close()


def insert_action_log_single(log: dict):
    conn = get_conn()
    conn.execute("""
        INSERT INTO action_logs
        (employee_id, timestamp, action, resource, resource_dept, is_violation, risk_weight)
        VALUES (:employee_id, :timestamp, :action, :resource, :resource_dept, :is_violation, :risk_weight)
    """, log)
    conn.commit()
    conn.close()


def get_action_logs_since(since_id: int, limit: int = 100):
    """Return action_logs inserted after since_id, joined with employee info."""
    conn = get_conn()
    rows = conn.execute("""
        SELECT al.id, al.employee_id, al.timestamp, al.action,
               al.resource, al.resource_dept, al.is_violation, al.risk_weight,
               e.name, e.department as emp_dept, e.behavior_profile
        FROM action_logs al
        JOIN employees e ON e.employee_id = al.employee_id
        WHERE al.id > ?
        ORDER BY al.id ASC LIMIT ?
    """, (since_id, limit)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Read helpers
# ---------------------------------------------------------------------------

def get_all_employees_with_latest_log():
    conn = get_conn()
    rows = conn.execute("""
        SELECT e.*,
               a.risk_prediction,
               a.risk_score_rolling_7d,
               a.login_count,
               a.sensitive_files_accessed,
               a.bulk_download_mb,
               a.usb_usage,
               a.failed_login_attempts,
               a.timestamp,
               COALESCE(se.event_count, 0) AS security_event_count
        FROM employees e
        LEFT JOIN activity_logs a ON a.id = (
            SELECT id FROM activity_logs
            WHERE employee_id = e.employee_id
            ORDER BY timestamp DESC LIMIT 1
        )
        LEFT JOIN (
            SELECT employee_id, COUNT(*) AS event_count
            FROM security_events GROUP BY employee_id
        ) se ON se.employee_id = e.employee_id
        ORDER BY se.event_count DESC, a.risk_score_rolling_7d DESC
    """).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_employee(employee_id: str):
    conn = get_conn()
    row = conn.execute(
        "SELECT * FROM employees WHERE employee_id = ?", (employee_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def get_employee_by_name_and_id(name: str, employee_id: str):
    conn = get_conn()
    row = conn.execute(
        "SELECT * FROM employees WHERE employee_id = ? AND LOWER(name) = LOWER(?)",
        (employee_id, name)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def get_employee_logs(employee_id: str, limit: int = 7):
    conn = get_conn()
    rows = conn.execute("""
        SELECT * FROM activity_logs
        WHERE employee_id = ?
        ORDER BY timestamp DESC LIMIT ?
    """, (employee_id, limit)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_employee_action_logs(employee_id: str, limit: int = 50):
    conn = get_conn()
    rows = conn.execute("""
        SELECT * FROM action_logs
        WHERE employee_id = ?
        ORDER BY timestamp DESC LIMIT ?
    """, (employee_id, limit)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_alerts(limit: int = 20):
    conn = get_conn()
    rows = conn.execute("""
        SELECT e.name, e.department, e.employee_id,
               a.risk_score_rolling_7d, a.timestamp,
               COUNT(se.id) AS event_count
        FROM employees e
        LEFT JOIN activity_logs a ON a.id = (
            SELECT id FROM activity_logs
            WHERE employee_id = e.employee_id
            ORDER BY timestamp DESC LIMIT 1
        )
        LEFT JOIN security_events se ON se.employee_id = e.employee_id
        GROUP BY e.employee_id
        HAVING event_count > 0
        ORDER BY event_count DESC, a.risk_score_rolling_7d DESC
        LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_violations(limit: int = 50):
    """Return cross-department access violations from action_logs."""
    conn = get_conn()
    rows = conn.execute("""
        SELECT al.*, e.name, e.department as emp_dept
        FROM action_logs al
        JOIN employees e ON e.employee_id = al.employee_id
        WHERE al.is_violation = 1
        ORDER BY al.timestamp DESC LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_recent_action_logs(limit: int = 60):
    """Most recent action-level events across all employees."""
    conn = get_conn()
    rows = conn.execute("""
        SELECT al.*, e.name, e.department as emp_dept, e.behavior_profile
        FROM action_logs al
        JOIN employees e ON e.employee_id = al.employee_id
        ORDER BY al.timestamp DESC LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_all_employees_basic():
    """Minimal employee info for directory / email autocomplete."""
    conn = get_conn()
    rows = conn.execute(
        "SELECT employee_id, name, department, email FROM employees ORDER BY department, name"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def insert_email(email: dict):
    conn = get_conn()
    conn.execute("""
        INSERT INTO emails
        (from_id, to_id, from_name, to_name, subject, body, attachment, timestamp)
        VALUES (:from_id, :to_id, :from_name, :to_name, :subject, :body, :attachment, :timestamp)
    """, email)
    conn.commit()
    conn.close()


def get_inbox(employee_id: str) -> list[dict]:
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM emails WHERE to_id = ? ORDER BY timestamp DESC LIMIT 50",
        (employee_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def mark_email_read(email_id: int):
    conn = get_conn()
    conn.execute("UPDATE emails SET read = 1 WHERE id = ?", (email_id,))
    conn.commit()
    conn.close()


def suspend_employee(employee_id: str):
    conn = get_conn()
    conn.execute("UPDATE employees SET suspended = 1 WHERE employee_id = ?", (employee_id,))
    conn.commit()
    conn.close()


def unsuspend_employee(employee_id: str):
    conn = get_conn()
    conn.execute("UPDATE employees SET suspended = 0 WHERE employee_id = ?", (employee_id,))
    conn.commit()
    conn.close()


def insert_security_event(event: dict):
    conn = get_conn()
    conn.execute("""
        INSERT INTO security_events (employee_id, event_type, detail, query, severity, timestamp)
        VALUES (:employee_id, :event_type, :detail, :query, :severity, :timestamp)
    """, event)
    conn.commit()
    conn.close()


def get_security_events(limit: int = 50):
    conn = get_conn()
    rows = conn.execute("""
        SELECT se.*, e.name, e.department
        FROM security_events se
        LEFT JOIN employees e ON e.employee_id = se.employee_id
        ORDER BY se.id DESC LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_stats():
    conn = get_conn()
    total = conn.execute("SELECT COUNT(*) FROM employees").fetchone()[0]
    flagged = conn.execute(
        "SELECT COUNT(DISTINCT employee_id) FROM security_events"
    ).fetchone()[0]
    high_risk = conn.execute("""
        SELECT COUNT(*) FROM (
            SELECT employee_id, COUNT(*) AS cnt
            FROM security_events
            WHERE severity IN ('critical','high')
            GROUP BY employee_id
            HAVING cnt >= 2
        )
    """).fetchone()[0]
    security_events_total = conn.execute(
        "SELECT COUNT(*) FROM security_events"
    ).fetchone()[0]
    violations = conn.execute(
        "SELECT COUNT(*) FROM action_logs WHERE is_violation = 1"
    ).fetchone()[0]
    conn.close()
    return {
        "total_employees":    total,
        "flagged_employees":  flagged,
        "high_risk_employees": high_risk,
        "total_alerts":       security_events_total,
        "policy_violations":  violations,
    }
