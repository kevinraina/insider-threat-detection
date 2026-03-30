"""
Virtual Company Simulator
--------------------------
Simulates AI employee agents with distinct personalities, department-based
access permissions, and action-level activity logs.

Each agent belongs to a department, has a behavior profile, and performs
actions during a simulated workday. Cross-department resource access is
flagged as a policy violation.
"""

import random
from datetime import datetime, timedelta

# ---------------------------------------------------------------------------
# Company structure
# ---------------------------------------------------------------------------

DEPARTMENTS = ["IT", "Finance", "HR", "R&D", "Sales"]

# Resources each department normally owns
DEPT_RESOURCES = {
    "IT": [
        "server_config.yaml", "network_topology.pdf", "firewall_rules.txt",
        "system_backup.tar", "vpn_credentials.txt", "patch_notes.md",
        "infra_diagram.png", "access_log.csv",
    ],
    "Finance": [
        "q4_budget.xlsx", "salary_sheet.xlsx", "audit_report.pdf",
        "expense_claims.csv", "tax_filing_2024.pdf", "payroll_run.xlsx",
        "vendor_payments.xlsx", "financial_forecast.pptx",
    ],
    "HR": [
        "employee_records.csv", "onboarding_checklist.docx",
        "performance_reviews.xlsx", "leave_tracker.xlsx",
        "recruitment_pipeline.xlsx", "hr_policy.pdf",
        "disciplinary_log.docx", "org_chart.pptx",
    ],
    "R&D": [
        "source_code_v3.zip", "research_paper_draft.docx",
        "patent_filing.pdf", "experiment_results.csv",
        "model_weights.pkl", "api_design.md",
        "roadmap_2025.pdf", "prototype_schematic.pdf",
    ],
    "Sales": [
        "client_list.xlsx", "sales_pipeline.xlsx", "deal_sheet_q4.pdf",
        "crm_export.csv", "pricing_strategy.pptx",
        "customer_contracts.pdf", "sales_forecast.xlsx", "lead_database.csv",
    ],
}

# Actions with risk weight (higher = more suspicious)
ACTIONS = {
    "login":            0.0,
    "logout":           0.0,
    "file_access":      0.1,
    "file_download":    0.3,
    "email_send":       0.1,
    "email_external":   0.4,
    "db_query":         0.2,
    "usb_copy":         0.9,
    "cloud_upload":     0.5,
    "web_browse":       0.0,
    "bulk_download":    0.7,
    "after_hours_access": 0.6,
}

# ---------------------------------------------------------------------------
# Employee name pool
# ---------------------------------------------------------------------------

FIRST_NAMES = [
    "Aarav", "Priya", "Rohan", "Anjali", "Vikram", "Neha", "Arjun", "Pooja",
    "Kiran", "Divya", "Rahul", "Sneha", "Aditya", "Meera", "Siddharth",
    "Kabir", "Shreya", "Nikhil", "Ananya", "Riya", "Gaurav", "Swati",
    "Abhishek", "Tanvi", "Varun", "Pallavi", "Pranav", "Isha", "Kartik",
    "Vaishnavi", "Dhruv", "Sakshi", "Yash", "Aditi", "Kunal", "Dipti",
    "Manish", "Seema", "Mohit", "Geeta", "Tushar", "Sunita", "Ankur",
    "Komal", "Deepak", "Nisha", "Vivek", "Rekha", "Sanjay", "Smita",
]
LAST_NAMES = [
    "Sharma", "Patel", "Mehta", "Singh", "Gupta", "Kumar", "Joshi", "Nair",
    "Iyer", "Reddy", "Verma", "Shah", "Desai", "Chopra", "Kapoor",
    "Trivedi", "Pandey", "Shukla", "Tiwari", "Srivastava",
    "Chaudhary", "Agarwal", "Mishra", "Bhat", "Rao",
]

# ---------------------------------------------------------------------------
# Department headcount
# ---------------------------------------------------------------------------

DEPT_DISTRIBUTION = {
    "IT":      10,
    "Finance": 10,
    "HR":       8,
    "R&D":     10,
    "Sales":   12,
}

# ---------------------------------------------------------------------------
# Behavior profiles
# ---------------------------------------------------------------------------

BEHAVIOR_PROFILES = {
    "normal_user": {
        "description": "Standard employee. Follows policy.",
        "weight": 0.80,
        "risk_multiplier": 0.2,
    },
    "power_user": {
        "description": "Highly active, accesses many files legitimately.",
        "weight": 0.17,
        "risk_multiplier": 0.35,
    },
    "careless_user": {
        "description": "Often logs in from new devices, ignores policies.",
        "weight": 0.03,
        "risk_multiplier": 0.50,
    },
    "malicious_insider": {
        "description": "Intentionally exfiltrating data.",
        "weight": 0.00,
        "risk_multiplier": 0.90,
    },
    "data_thief": {
        "description": "Stealthy. High-volume downloads at odd hours.",
        "weight": 0.00,
        "risk_multiplier": 0.95,
    },
}


def _pick_profile() -> str:
    roll = random.random()
    cumulative = 0.0
    for profile, cfg in BEHAVIOR_PROFILES.items():
        cumulative += cfg["weight"]
        if roll < cumulative:
            return profile
    return "normal_user"


# ---------------------------------------------------------------------------
# Employee generation
# ---------------------------------------------------------------------------

def generate_employees(seed: int = 42) -> list[dict]:
    random.seed(seed)

    # Fixed team members — always EMP001–EMP004 regardless of simulation seed
    TEAM = [
        {"employee_id": "EMP001", "name": "Kevin Raina",        "department": "IT",      "role_level": 2, "tenure_months": 24, "remote_worker": 0, "performance_score": 3.9, "prior_warnings": 0, "email": "kevin.raina@gmail.com",        "password": "kevin123",   "_profile": "normal_user"},
        {"employee_id": "EMP002", "name": "Harshal Kusalkar",   "department": "R&D",     "role_level": 3, "tenure_months": 20, "remote_worker": 1, "performance_score": 4.6, "prior_warnings": 0, "email": "harshal.kusalkar@gmail.com",   "password": "harshal123", "_profile": "power_user"},
        {"employee_id": "EMP003", "name": "Prajwal Kulkarni",   "department": "Finance", "role_level": 2, "tenure_months": 18, "remote_worker": 0, "performance_score": 4.3, "prior_warnings": 0, "email": "prajwal.kulkarni@gmail.com",   "password": "prajwal123", "_profile": "normal_user"},
        {"employee_id": "EMP004", "name": "Shubham Katakdhond", "department": "HR",      "role_level": 2, "tenure_months": 15, "remote_worker": 0, "performance_score": 3.9, "prior_warnings": 1, "email": "shubham.katakdhond@gmail.com", "password": "shubham123", "_profile": "careless_user"},
    ]

    employees = list(TEAM)
    emp_num = len(TEAM) + 1

    for dept, count in DEPT_DISTRIBUTION.items():
        for _ in range(count):
            name = f"{random.choice(FIRST_NAMES)} {random.choice(LAST_NAMES)}"
            emp_id = f"EMP{emp_num:03d}"
            email = f"{name.lower().replace(' ', '.')}.{emp_num}@gmail.com"
            profile = _pick_profile()

            employees.append({
                "employee_id":       emp_id,
                "name":              name,
                "department":        dept,
                "role_level":        random.randint(1, 4),
                "tenure_months":     random.randint(6, 180),
                "remote_worker":     random.choice([0, 1]),
                "performance_score": round(random.uniform(2.0, 5.0), 2),
                "prior_warnings":    random.choice([0, 0, 0, 1, 2]),
                "email":             email,
                "password":          f"pass{emp_num:03d}",
                "_profile":          profile,
            })
            emp_num += 1

    return employees


# ---------------------------------------------------------------------------
# Action-level simulation (per agent, per day)
# ---------------------------------------------------------------------------

def _workday_hours(profile: str) -> list[int]:
    """Return the hours during which this agent is active."""
    if profile in ("normal_user", "power_user"):
        return list(range(9, 18))           # 9 AM – 5 PM
    if profile == "careless_user":
        return list(range(8, 20))           # long hours
    if profile == "malicious_insider":
        return list(range(9, 18)) + [22, 23, 0, 1, 2]  # after-hours too
    if profile == "data_thief":
        return [23, 0, 1, 2, 3, 4]         # almost exclusively after hours
    return list(range(9, 18))


def _pick_resource(emp_dept: str, profile: str) -> tuple[str, str]:
    """
    Returns (resource_name, owner_dept).
    Malicious/data_thief agents sometimes access other departments' resources.
    """
    # Cross-department access probability by profile
    cross_prob = {
        "normal_user":       0.02,
        "power_user":        0.05,
        "careless_user":     0.10,
        "malicious_insider": 0.45,
        "data_thief":        0.60,
    }.get(profile, 0.02)

    if random.random() < cross_prob:
        # Access a foreign department's resource
        foreign_dept = random.choice([d for d in DEPARTMENTS if d != emp_dept])
        resource = random.choice(DEPT_RESOURCES[foreign_dept])
        return resource, foreign_dept
    else:
        resource = random.choice(DEPT_RESOURCES[emp_dept])
        return resource, emp_dept


def _action_count(profile: str) -> int:
    """How many actions does this agent perform per simulated day."""
    counts = {
        "normal_user":       (5, 15),
        "power_user":        (15, 35),
        "careless_user":     (8, 20),
        "malicious_insider": (20, 50),
        "data_thief":        (30, 80),
    }
    lo, hi = counts.get(profile, (5, 15))
    return random.randint(lo, hi)


def _generate_actions_for_agent(emp: dict, date: datetime) -> list[dict]:
    """Generate individual action-level log entries for one employee on one day."""
    profile = emp["_profile"]
    hours = _workday_hours(profile)
    n_actions = _action_count(profile)
    actions = []

    # Always start with login
    login_hour = random.choice(hours[:max(1, len(hours)//3)])
    ts = date.replace(hour=login_hour, minute=random.randint(0, 59), second=0)
    actions.append({
        "employee_id":     emp["employee_id"],
        "timestamp":       ts.strftime("%Y-%m-%d %H:%M:%S"),
        "action":          "login",
        "resource":        "workstation",
        "resource_dept":   emp["department"],
        "is_violation":    0,
        "risk_weight":     0.0,
    })

    # Simulate the rest of the day's activity
    for _ in range(n_actions - 1):
        hour = random.choice(hours)
        minute = random.randint(0, 59)
        ts = date.replace(hour=hour % 24, minute=minute, second=random.randint(0, 59))

        # Pick an action type weighted by profile
        if profile == "data_thief":
            action = random.choices(
                ["bulk_download", "usb_copy", "file_download", "file_access", "cloud_upload"],
                weights=[0.35, 0.25, 0.20, 0.10, 0.10]
            )[0]
        elif profile == "malicious_insider":
            action = random.choices(
                ["file_access", "file_download", "email_external", "bulk_download", "usb_copy", "db_query"],
                weights=[0.20, 0.20, 0.20, 0.15, 0.10, 0.15]
            )[0]
        elif profile == "power_user":
            action = random.choices(
                ["file_access", "email_send", "db_query", "file_download", "web_browse"],
                weights=[0.30, 0.25, 0.20, 0.15, 0.10]
            )[0]
        elif profile == "careless_user":
            action = random.choices(
                ["file_access", "email_send", "email_external", "file_download", "web_browse"],
                weights=[0.25, 0.20, 0.20, 0.20, 0.15]
            )[0]
        else:  # normal_user
            action = random.choices(
                ["file_access", "email_send", "web_browse", "db_query", "file_download"],
                weights=[0.35, 0.30, 0.15, 0.15, 0.05]
            )[0]

        resource, res_dept = _pick_resource(emp["department"], profile)
        is_violation = int(res_dept != emp["department"])

        # After-hours flag
        if hour in [22, 23, 0, 1, 2, 3, 4, 5]:
            action = "after_hours_access" if action == "file_access" else action

        actions.append({
            "employee_id":  emp["employee_id"],
            "timestamp":    ts.strftime("%Y-%m-%d %H:%M:%S"),
            "action":       action,
            "resource":     resource,
            "resource_dept": res_dept,
            "is_violation": is_violation,
            "risk_weight":  ACTIONS.get(action, 0.1) + (0.3 if is_violation else 0),
        })

    # Logout
    logout_hour = random.choice(hours[-max(1, len(hours)//3):])
    ts = date.replace(hour=logout_hour % 24, minute=random.randint(0, 59), second=0)
    actions.append({
        "employee_id":  emp["employee_id"],
        "timestamp":    ts.strftime("%Y-%m-%d %H:%M:%S"),
        "action":       "logout",
        "resource":     "workstation",
        "resource_dept": emp["department"],
        "is_violation": 0,
        "risk_weight":  0.0,
    })

    return actions


def generate_action_logs(employees: list[dict], days: int = 7) -> list[dict]:
    """Generate detailed action-level logs for all employees across `days` days."""
    all_logs = []
    base_date = datetime.now() - timedelta(days=days - 1)
    for emp in employees:
        for d in range(days):
            date = base_date + timedelta(days=d)
            logs = _generate_actions_for_agent(emp, date)
            all_logs.extend(logs)
    return all_logs


# ---------------------------------------------------------------------------
# Summary-level activity logs (for ML model features)
# ---------------------------------------------------------------------------

def _rng_activity(profile: str) -> dict:
    if profile in ("normal_user",):
        return dict(
            login_count=random.randint(1, 8),
            after_hours_login_ratio=round(random.uniform(0.0, 0.10), 2),
            weekend_login=random.randint(0, 1),
            failed_login_attempts=random.randint(0, 2),
            new_device_login=0,
            new_location_login=0,
            files_accessed=random.randint(5, 30),
            sensitive_files_accessed=random.randint(0, 2),
            bulk_download_mb=round(random.uniform(5, 80), 2),
            usb_usage=0,
            cloud_upload_mb=round(random.uniform(1, 30), 2),
            unusual_file_time=0,
            emails_sent=random.randint(5, 25),
            external_emails=random.randint(0, 4),
            attachment_count=random.randint(0, 5),
            large_attachment_flag=0,
            new_external_contact=0,
            login_deviation_score=round(random.uniform(-1.5, 0.8), 2),
            file_access_deviation_score=round(random.uniform(-1.0, 0.8), 2),
            email_deviation_score=round(random.uniform(-1.0, 0.8), 2),
            risk_score_rolling_7d=round(random.uniform(0.05, 0.30), 2),
        )
    if profile == "power_user":
        return dict(
            login_count=random.randint(8, 18),
            after_hours_login_ratio=round(random.uniform(0.05, 0.20), 2),
            weekend_login=random.randint(0, 2),
            failed_login_attempts=random.randint(0, 3),
            new_device_login=random.randint(0, 1),
            new_location_login=0,
            files_accessed=random.randint(30, 80),
            sensitive_files_accessed=random.randint(1, 5),
            bulk_download_mb=round(random.uniform(50, 200), 2),
            usb_usage=0,
            cloud_upload_mb=round(random.uniform(20, 80), 2),
            unusual_file_time=0,
            emails_sent=random.randint(20, 60),
            external_emails=random.randint(2, 10),
            attachment_count=random.randint(5, 20),
            large_attachment_flag=random.randint(0, 1),
            new_external_contact=0,
            login_deviation_score=round(random.uniform(0.5, 1.8), 2),
            file_access_deviation_score=round(random.uniform(0.5, 1.5), 2),
            email_deviation_score=round(random.uniform(0.3, 1.2), 2),
            risk_score_rolling_7d=round(random.uniform(0.25, 0.50), 2),
        )
    if profile == "careless_user":
        return dict(
            login_count=random.randint(5, 14),
            after_hours_login_ratio=round(random.uniform(0.10, 0.35), 2),
            weekend_login=random.randint(1, 4),
            failed_login_attempts=random.randint(3, 8),
            new_device_login=random.randint(0, 1),
            new_location_login=random.randint(0, 1),
            files_accessed=random.randint(20, 60),
            sensitive_files_accessed=random.randint(2, 7),
            bulk_download_mb=round(random.uniform(60, 300), 2),
            usb_usage=random.choice([0, 0, 1]),
            cloud_upload_mb=round(random.uniform(20, 100), 2),
            unusual_file_time=random.randint(0, 1),
            emails_sent=random.randint(15, 50),
            external_emails=random.randint(5, 18),
            attachment_count=random.randint(5, 20),
            large_attachment_flag=random.randint(0, 1),
            new_external_contact=random.randint(0, 1),
            login_deviation_score=round(random.uniform(0.8, 2.2), 2),
            file_access_deviation_score=round(random.uniform(0.5, 2.0), 2),
            email_deviation_score=round(random.uniform(0.5, 1.8), 2),
            risk_score_rolling_7d=round(random.uniform(0.30, 0.60), 2),
        )
    if profile == "malicious_insider":
        return dict(
            login_count=random.randint(10, 22),
            after_hours_login_ratio=round(random.uniform(0.35, 0.75), 2),
            weekend_login=random.randint(3, 7),
            failed_login_attempts=random.randint(4, 12),
            new_device_login=1,
            new_location_login=1,
            files_accessed=random.randint(60, 180),
            sensitive_files_accessed=random.randint(8, 25),
            bulk_download_mb=round(random.uniform(300, 900), 2),
            usb_usage=1,
            cloud_upload_mb=round(random.uniform(80, 400), 2),
            unusual_file_time=1,
            emails_sent=random.randint(40, 120),
            external_emails=random.randint(15, 45),
            attachment_count=random.randint(10, 35),
            large_attachment_flag=1,
            new_external_contact=1,
            login_deviation_score=round(random.uniform(2.2, 4.5), 2),
            file_access_deviation_score=round(random.uniform(2.0, 4.5), 2),
            email_deviation_score=round(random.uniform(2.0, 4.0), 2),
            risk_score_rolling_7d=round(random.uniform(0.65, 0.95), 2),
        )
    # data_thief
    return dict(
        login_count=random.randint(8, 20),
        after_hours_login_ratio=round(random.uniform(0.60, 0.95), 2),
        weekend_login=random.randint(4, 7),
        failed_login_attempts=random.randint(2, 8),
        new_device_login=1,
        new_location_login=1,
        files_accessed=random.randint(100, 300),
        sensitive_files_accessed=random.randint(15, 40),
        bulk_download_mb=round(random.uniform(600, 1500), 2),
        usb_usage=1,
        cloud_upload_mb=round(random.uniform(200, 700), 2),
        unusual_file_time=1,
        emails_sent=random.randint(30, 100),
        external_emails=random.randint(20, 60),
        attachment_count=random.randint(15, 50),
        large_attachment_flag=1,
        new_external_contact=1,
        login_deviation_score=round(random.uniform(3.0, 5.5), 2),
        file_access_deviation_score=round(random.uniform(3.0, 5.5), 2),
        email_deviation_score=round(random.uniform(2.5, 5.0), 2),
        risk_score_rolling_7d=round(random.uniform(0.75, 1.0), 2),
    )


def generate_activity_logs(employees: list[dict], days: int = 7) -> list[dict]:
    """Generate summary-level feature logs (one row per employee per day) for the ML model."""
    from datetime import datetime, timedelta
    logs = []
    base = datetime.now() - timedelta(days=days - 1)
    for emp in employees:
        profile = emp.get("_profile", "normal_user")
        for d in range(days):
            ts = (base + timedelta(days=d)).strftime("%Y-%m-%d %H:%M:%S")
            activity = _rng_activity(profile)
            logs.append({"employee_id": emp["employee_id"], "timestamp": ts, **activity, "risk_prediction": None})
    return logs


def pick_live_action(profile: str) -> str:
    """Pick a single action type for a live simulation tick, weighted by profile."""
    if profile == "data_thief":
        return random.choices(
            ["bulk_download", "usb_copy", "file_download", "cloud_upload", "file_access"],
            weights=[0.30, 0.25, 0.20, 0.15, 0.10]
        )[0]
    if profile == "malicious_insider":
        return random.choices(
            ["email_external", "file_download", "bulk_download", "db_query", "file_access", "usb_copy"],
            weights=[0.25, 0.20, 0.18, 0.17, 0.10, 0.10]
        )[0]
    if profile == "careless_user":
        return random.choices(
            ["file_access", "email_external", "file_download", "email_send", "web_browse"],
            weights=[0.25, 0.22, 0.20, 0.18, 0.15]
        )[0]
    if profile == "power_user":
        return random.choices(
            ["db_query", "file_access", "email_send", "file_download", "web_browse"],
            weights=[0.28, 0.27, 0.22, 0.15, 0.08]
        )[0]
    # normal_user
    return random.choices(
        ["file_access", "email_send", "web_browse", "db_query", "file_download"],
        weights=[0.35, 0.30, 0.18, 0.12, 0.05]
    )[0]


def build_prediction_payload(emp: dict, activity: dict) -> dict:
    """Build the full feature dict required by the ML preprocessor (includes employee_id)."""
    emp_num = int(emp["employee_id"].replace("EMP", ""))
    return {
        "employee_id":               emp_num,
        "department":                emp["department"],
        "role_level":                emp["role_level"],
        "tenure_months":             emp["tenure_months"],
        "remote_worker":             emp["remote_worker"],
        "performance_score":         emp["performance_score"],
        "prior_warnings":            emp["prior_warnings"],
        "login_count":               activity["login_count"],
        "after_hours_login_ratio":   activity["after_hours_login_ratio"],
        "weekend_login":             activity["weekend_login"],
        "failed_login_attempts":     activity["failed_login_attempts"],
        "new_device_login":          activity["new_device_login"],
        "new_location_login":        activity["new_location_login"],
        "files_accessed":            activity["files_accessed"],
        "sensitive_files_accessed":  activity["sensitive_files_accessed"],
        "bulk_download_mb":          activity["bulk_download_mb"],
        "usb_usage":                 activity["usb_usage"],
        "cloud_upload_mb":           activity["cloud_upload_mb"],
        "unusual_file_time":         activity["unusual_file_time"],
        "emails_sent":               activity["emails_sent"],
        "external_emails":           activity["external_emails"],
        "attachment_count":          activity["attachment_count"],
        "large_attachment_flag":     activity["large_attachment_flag"],
        "new_external_contact":      activity["new_external_contact"],
        "login_deviation_score":     activity["login_deviation_score"],
        "file_access_deviation_score": activity["file_access_deviation_score"],
        "email_deviation_score":     activity["email_deviation_score"],
        "risk_score_rolling_7d":     activity["risk_score_rolling_7d"],
    }

# Expose profile descriptions for UI
PROFILE_INFO = {k: v["description"] for k, v in BEHAVIOR_PROFILES.items()}
