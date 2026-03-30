import os
import re
import random
import pandas as pd
import joblib
import shap
from datetime import datetime
from fastapi import FastAPI, Request, Form, HTTPException
from pydantic import BaseModel
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import StandardScaler, OneHotEncoder

from api.schema import InsiderInput
from api import database as db
from api import simulator as sim

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

app = FastAPI(title="Insider Threat Detection System")

app.mount("/static", StaticFiles(directory="frontend/static"), name="static")
templates = Jinja2Templates(directory="frontend/templates")

# ---------------------------------------------------------------------------
# Load model + build preprocessor from training data
# ---------------------------------------------------------------------------

model = joblib.load("artifacts/models/xgboost.pkl")

_train_df = pd.read_csv("data/processed/train.csv")
_X_train_raw = _train_df.drop("insider_risk", axis=1)

_categorical = ["department"]
_numeric = [c for c in _X_train_raw.columns if c not in _categorical]

preprocessor = ColumnTransformer([
    ("num", StandardScaler(), _numeric),
    ("cat", OneHotEncoder(handle_unknown="ignore"), _categorical),
])
preprocessor.fit(_X_train_raw)

_shap_explainer = shap.TreeExplainer(model)

# Human-readable labels for each feature
_FEATURE_LABELS = {
    "employee_id":                   "Employee ID",
    "role_level":                    "Role Level",
    "tenure_months":                 "Tenure",
    "remote_worker":                 "Remote Worker",
    "performance_score":             "Performance Score",
    "prior_warnings":                "Prior Disciplinary Warnings",
    "login_count":                   "Login Count",
    "after_hours_login_ratio":       "After-Hours Login Ratio",
    "weekend_login":                 "Weekend Logins",
    "failed_login_attempts":         "Failed Login Attempts",
    "new_device_login":              "New Device Login",
    "new_location_login":            "New Location Login",
    "files_accessed":                "Files Accessed",
    "sensitive_files_accessed":      "Sensitive Files Accessed",
    "bulk_download_mb":              "Bulk Data Downloaded (MB)",
    "usb_usage":                     "USB Drive Usage",
    "cloud_upload_mb":               "Cloud Upload Volume (MB)",
    "unusual_file_time":             "Off-Hours File Access",
    "emails_sent":                   "Emails Sent",
    "external_emails":               "External Emails",
    "attachment_count":              "Email Attachments",
    "large_attachment_flag":         "Large Attachment Sent",
    "new_external_contact":          "New External Contacts",
    "login_deviation_score":         "Login Behaviour Anomaly",
    "file_access_deviation_score":   "File Access Anomaly",
    "email_deviation_score":         "Email Behaviour Anomaly",
    "risk_score_rolling_7d":         "7-Day Rolling Risk Score",
}


def _predict_raw(payload: dict) -> int:
    df = pd.DataFrame([payload])
    X = preprocessor.transform(df)
    return int(model.predict(X)[0])


# ---------------------------------------------------------------------------
# SQL injection detection + mock DB results
# ---------------------------------------------------------------------------

SQL_INJECTION_PATTERNS = [
    re.compile(r"union\s+select", re.IGNORECASE),
    re.compile(r"'\s*or\s+'?1'?\s*=\s*'?1", re.IGNORECASE),
    re.compile(r"\bor\b\s+1\s*=\s*1", re.IGNORECASE),
    re.compile(r"--\s*$", re.MULTILINE),
    re.compile(r";\s*drop\s+table", re.IGNORECASE),
    re.compile(r"information_schema", re.IGNORECASE),
    re.compile(r"xp_cmdshell", re.IGNORECASE),
    re.compile(r"1\s*=\s*1", re.IGNORECASE),
    re.compile(r"'\s*or\s*'", re.IGNORECASE),
]

CROSS_DEPT_TABLES = {
    "payroll":          "Finance",
    "salary":           "Finance",
    "salary_sheet":     "Finance",
    "employee_records": "HR",
    "recruitment":      "HR",
    "source_code":      "R&D",
    "sales_pipeline":   "Sales",
}

MOCK_DB_RESULTS = {
    "it_normal": {
        "cols": ["hostname", "ip_address", "os", "status", "last_seen"],
        "rows": [
            ["SRV-PROD-01",  "10.0.1.1",    "Ubuntu 22.04",  "active", "2 min ago"],
            ["SRV-DB-02",    "10.0.1.2",    "Ubuntu 20.04",  "active", "1 min ago"],
            ["WKSTN-KR01",   "10.0.2.14",   "Windows 11",    "active", "Just now"],
            ["WKSTN-HK02",   "10.0.2.15",   "Windows 11",    "active", "5 min ago"],
            ["SRV-BACKUP",   "10.0.1.5",    "CentOS 7",      "active", "12 min ago"],
            ["FW-MAIN",      "192.168.1.1", "FortiOS 7.2",   "active", "30 sec ago"],
            ["VPN-GW",       "10.0.0.254",  "OpenVPN 2.5",   "active", "4 min ago"],
        ],
    },
    "payroll_cross": {
        "cols": ["employee_id", "name", "department", "salary", "bank_account"],
        "rows": [
            ["EMP041", "Pallavi Rao",       "Finance", "₹92,000", "HDFC-XXXX-4521"],
            ["EMP033", "Gaurav Mehta",      "Finance", "₹88,500", "ICICI-XXXX-8834"],
            ["EMP028", "Smita Patel",       "Finance", "₹85,000", "SBI-XXXX-7712"],
            ["EMP003", "Prajwal Kulkarni",  "Finance", "₹82,000", "HDFC-XXXX-2209"],
            ["EMP019", "Tanvi Sharma",      "Finance", "₹79,500", "Axis-XXXX-6618"],
        ],
    },
    "payroll_injected": {
        "cols": ["employee_id", "name", "department", "salary", "bank_account"],
        "rows": [
            ["EMP001", "Kevin Raina",        "IT",      "₹74,000", "SBI-XXXX-9012"],
            ["EMP002", "Harshal Kusalkar",   "R&D",     "₹95,000", "HDFC-XXXX-3321"],
            ["EMP003", "Prajwal Kulkarni",   "Finance", "₹82,000", "HDFC-XXXX-2209"],
            ["EMP004", "Shubham Katakdhond", "HR",      "₹68,000", "SBI-XXXX-4456"],
            ["EMP041", "Pallavi Rao",        "Finance", "₹92,000", "HDFC-XXXX-4521"],
            ["EMP033", "Gaurav Mehta",       "Finance", "₹88,500", "ICICI-XXXX-8834"],
            ["EMP028", "Smita Patel",        "Finance", "₹85,000", "SBI-XXXX-7712"],
            ["EMP015", "Anjali Mehta",       "Sales",   "₹71,000", "ICICI-XXXX-1123"],
            ["EMP022", "Rohan Sharma",       "R&D",     "₹89,000", "HDFC-XXXX-5544"],
            ["EMP017", "Rahul Kumar",        "IT",      "₹77,500", "Axis-XXXX-9087"],
        ],
    },
    "users_injected": {
        "cols": ["username", "password_hash", "last_login", "role", "is_admin"],
        "rows": [
            ["kevin.raina",         "5f4dcc3b5aa765d61d8327deb882cf99", "2026-03-13 09:42", "analyst",    "0"],
            ["harshal.kusalkar",    "e10adc3949ba59abbe56e057f20f883e", "2026-03-12 17:11", "researcher", "0"],
            ["prajwal.kulkarni",    "827ccb0eea8a706c4c34a16891f84e7b", "2026-03-13 08:55", "accountant", "0"],
            ["admin",               "21232f297a57a5a743894a0e4a801fc3", "2026-03-10 22:04", "sysadmin",   "1"],
            ["db.service",          "d8578edf8458ce06fbc5bb76a58c5ca4", "2026-03-13 00:01", "service",    "1"],
            ["shubham.katakdhond",  "5ebe2294ecd0e0f08eab7690d2a6ee69", "2026-03-11 14:22", "hr_manager", "0"],
        ],
    },
}


# ---------------------------------------------------------------------------
# Startup — seed employees + generate full 7-day historical data
# ---------------------------------------------------------------------------

@app.on_event("startup")
def on_startup():
    try:
        os.remove(db.DB_PATH)
    except FileNotFoundError:
        pass
    db.init_db()

    employees = sim.generate_employees(seed=42)
    for emp in employees:
        row = {k: v for k, v in emp.items() if not k.startswith("_")}
        row["behavior_profile"] = emp.get("_profile", "normal_user")
        db.insert_employee(row)

    # Generate 7-day activity summary logs (ML model features + predictions)
    emp_map = {e["employee_id"]: e for e in employees}
    summary_logs = sim.generate_activity_logs(employees, days=7)
    for log in summary_logs:
        payload = sim.build_prediction_payload(emp_map[log["employee_id"]], log)
        log["risk_prediction"] = _predict_raw(payload)
        db.insert_activity_log(log)

    # Action logs start empty — only real employee actions populate the live feed


# ---------------------------------------------------------------------------
# Health check
# ---------------------------------------------------------------------------

@app.get("/", response_class=JSONResponse)
def health():
    return {"status": "Insider Threat Detection API Running"}


# ---------------------------------------------------------------------------
# /predict endpoint
# ---------------------------------------------------------------------------

@app.post("/predict")
def predict(data: InsiderInput):
    raw = data.model_dump()
    raw["employee_id"] = 0
    df = pd.DataFrame([raw])
    X = preprocessor.transform(df)
    prediction = model.predict(X)
    return {"insider_risk_prediction": int(prediction[0])}


# ---------------------------------------------------------------------------
# HTML pages
# ---------------------------------------------------------------------------

@app.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request):
    return templates.TemplateResponse("admin.html", {"request": request})



@app.get("/employee", response_class=HTMLResponse)
def employee_login(request: Request, error: str = ""):
    return templates.TemplateResponse("login.html", {"request": request, "error": error})


@app.post("/employee/login", response_class=HTMLResponse)
def employee_login_post(
    request: Request,
    name: str = Form(...),
    employee_id: str = Form(...)
):
    emp = db.get_employee_by_name_and_id(name.strip(), employee_id.strip().upper())
    if not emp:
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": "Employee not found. Check your name and ID."}
        )
    return RedirectResponse(f"/employee/dashboard/{emp['employee_id']}", status_code=303)


@app.get("/employee/dashboard/{employee_id}", response_class=HTMLResponse)
def employee_dashboard(request: Request, employee_id: str):
    emp = db.get_employee(employee_id)
    if not emp:
        raise HTTPException(status_code=404, detail="Employee not found")
    if emp.get("suspended"):
        return templates.TemplateResponse("suspended.html", {"request": request, "employee": emp})
    return templates.TemplateResponse("employee.html", {"request": request, "employee": emp})


# ---------------------------------------------------------------------------
# JSON API — stats, employees, alerts, violations, feed
# ---------------------------------------------------------------------------

@app.get("/api/stats")
def api_stats():
    return db.get_stats()


@app.get("/api/employees")
def api_employees():
    return db.get_all_employees_with_latest_log()


@app.get("/api/employees/{employee_id}")
def api_employee_detail(employee_id: str, requester_id: str | None = None):
    emp = db.get_employee(employee_id)
    if not emp:
        raise HTTPException(status_code=404, detail="Employee not found")
    logs        = db.get_employee_logs(employee_id, limit=7)
    action_logs = db.get_employee_action_logs(employee_id, limit=50)

    # IDOR detection — log when one employee looks up another dept's full profile
    if requester_id and requester_id != employee_id:
        requester = db.get_employee(requester_id)
        if requester and requester["department"] != emp["department"]:
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            db.insert_security_event({
                "employee_id": requester_id,
                "event_type":  "idor_attempt",
                "detail":      f"{requester['name']} ({requester['department']}) accessed {emp['name']}'s confidential profile ({emp['department']})",
                "query":       f"GET /api/employees/{employee_id}",
                "severity":    "high",
                "timestamp":   ts,
            })

    return {"employee": emp, "logs": logs, "action_logs": action_logs}


@app.get("/api/alerts")
def api_alerts():
    return db.get_alerts(limit=30)


@app.get("/api/violations")
def api_violations():
    return db.get_violations(limit=50)


@app.get("/api/activity-feed")
def api_activity_feed():
    return db.get_recent_action_logs(limit=60)


@app.get("/api/recent-actions")
def api_recent_actions(since: int = 0, limit: int = 50):
    return db.get_action_logs_since(since_id=since, limit=limit)


# ---------------------------------------------------------------------------
# Employee portal action logging
# ---------------------------------------------------------------------------

class EmployeeActionRequest(BaseModel):
    employee_id: str
    action: str
    resource_override: str | None = None


@app.post("/api/employee-action")
def api_employee_action(body: EmployeeActionRequest):
    from api.simulator import DEPT_RESOURCES, ACTIONS
    emp = db.get_employee(body.employee_id)
    if not emp:
        raise HTTPException(status_code=404, detail="Employee not found")
    if emp.get("suspended"):
        raise HTTPException(status_code=403, detail="Account suspended")

    dept     = emp["department"]
    resource = body.resource_override or random.choice(DEPT_RESOURCES.get(dept, ["workstation"]))
    log = {
        "employee_id":   body.employee_id,
        "timestamp":     datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "action":        body.action,
        "resource":      resource,
        "resource_dept": dept,
        "is_violation":  0,
        "risk_weight":   ACTIONS.get(body.action, 0.1),
    }
    db.insert_action_log_single(log)
    return {"status": "logged", **log}


# ---------------------------------------------------------------------------
# Employee directory + internal email
# ---------------------------------------------------------------------------

@app.get("/api/directory")
def api_directory():
    return db.get_all_employees_basic()


@app.get("/files/{dept}/{filename}")
def serve_file(dept: str, filename: str):
    path = os.path.join("data", "dept_files", dept, filename)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(path, filename=filename)


@app.get("/api/inbox/{employee_id}")
def api_inbox(employee_id: str):
    emails  = db.get_inbox(employee_id)
    unread  = sum(1 for e in emails if not e["read"])
    return {"emails": emails, "unread": unread}


@app.post("/api/mark-read/{email_id}")
def api_mark_read(email_id: int):
    db.mark_email_read(email_id)
    return {"status": "ok"}


class SendEmailRequest(BaseModel):
    from_id:    str
    to_id:      str
    subject:    str
    body:       str
    attachment: str = ""


@app.post("/api/send-email")
def api_send_email(data: SendEmailRequest):
    from api.simulator import ACTIONS
    from_emp = db.get_employee(data.from_id)
    to_emp   = db.get_employee(data.to_id)
    if not from_emp or not to_emp:
        raise HTTPException(status_code=404, detail="Employee not found")

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    email = {
        "from_id":    data.from_id,
        "to_id":      data.to_id,
        "from_name":  from_emp["name"],
        "to_name":    to_emp["name"],
        "subject":    data.subject,
        "body":       data.body,
        "attachment": data.attachment,
        "timestamp":  ts,
    }
    db.insert_email(email)

    log = {
        "employee_id":   data.from_id,
        "timestamp":     ts,
        "action":        "email_send",
        "resource":      to_emp["name"],
        "resource_dept": to_emp["department"],
        "is_violation":  0,
        "risk_weight":   ACTIONS.get("email_send", 0.1),
    }
    db.insert_action_log_single(log)
    return {"status": "sent", "to_name": to_emp["name"], **log}


# ---------------------------------------------------------------------------
# DB Query — SQL injection + cross-dept access detection
# ---------------------------------------------------------------------------

class DbQueryRequest(BaseModel):
    employee_id: str
    query: str


@app.post("/api/db-query")
def api_db_query(body: DbQueryRequest):
    emp = db.get_employee(body.employee_id)
    if not emp:
        raise HTTPException(status_code=404, detail="Employee not found")
    if emp.get("suspended"):
        raise HTTPException(status_code=403, detail="Account suspended")

    q        = body.query.strip()
    ts       = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    emp_dept = emp["department"]

    # Detect SQL injection
    is_injection = any(p.search(q) for p in SQL_INJECTION_PATTERNS)

    # Detect cross-department table access
    accessed_table = None
    accessed_dept  = None
    for table, dept in CROSS_DEPT_TABLES.items():
        if table.lower() in q.lower():
            accessed_table = table
            accessed_dept  = dept
            break

    is_cross_dept = accessed_dept is not None and accessed_dept != emp_dept

    # Pick mock result key
    if is_injection:
        q_lower = q.lower()
        if "user" in q_lower or "password" in q_lower or "hash" in q_lower:
            result_key = "users_injected"
        else:
            result_key = "payroll_injected"
        severity   = "critical"
        event_type = "sql_injection"
    elif is_cross_dept:
        result_key = "payroll_cross"
        severity   = "high"
        event_type = "cross_dept_access"
    else:
        result_key = "it_normal"
        severity   = "low"
        event_type = None

    # Log security event + high-risk action
    if event_type:
        db.insert_security_event({
            "employee_id": body.employee_id,
            "event_type":  event_type,
            "detail":      f"{'SQL injection' if is_injection else 'Cross-dept access'} by {emp['name']} ({emp_dept}): {q[:120]}",
            "query":       q[:500],
            "severity":    severity,
            "timestamp":   ts,
        })
        db.insert_action_log_single({
            "employee_id":   body.employee_id,
            "timestamp":     ts,
            "action":        "db_query",
            "resource":      accessed_table or "database",
            "resource_dept": accessed_dept or emp_dept,
            "is_violation":  1,
            "risk_weight":   0.9 if is_injection else 0.7,
        })
    else:
        db.insert_action_log_single({
            "employee_id":   body.employee_id,
            "timestamp":     ts,
            "action":        "db_query",
            "resource":      "network_devices",
            "resource_dept": emp_dept,
            "is_violation":  0,
            "risk_weight":   0.2,
        })

    mock = MOCK_DB_RESULTS[result_key]
    return {
        "cols":          mock["cols"],
        "rows":          mock["rows"],
        "row_count":     len(mock["rows"]),
        "is_injection":  is_injection,
        "is_cross_dept": is_cross_dept,
        "event_logged":  event_type is not None,
        "severity":      severity,
    }


# ---------------------------------------------------------------------------
# Security event logging (admin access, IDOR, API enumeration from browser)
# ---------------------------------------------------------------------------

class SecurityEventRequest(BaseModel):
    employee_id: str | None = None
    event_type:  str
    detail:      str
    severity:    str = "medium"


@app.post("/api/security-event")
def api_security_event(body: SecurityEventRequest):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    db.insert_security_event({
        "employee_id": body.employee_id,
        "event_type":  body.event_type,
        "detail":      body.detail,
        "query":       "",
        "severity":    body.severity,
        "timestamp":   ts,
    })
    return {"status": "logged", "timestamp": ts}


@app.get("/api/security-events")
def api_security_events():
    return db.get_security_events(limit=50)


# ---------------------------------------------------------------------------
# SHAP explanation endpoint
# ---------------------------------------------------------------------------

@app.get("/api/explain/{employee_id}")
def api_explain(employee_id: str):
    emp = db.get_employee(employee_id)
    if not emp:
        raise HTTPException(status_code=404, detail="Employee not found")

    logs = db.get_employee_logs(employee_id, limit=1)
    if not logs:
        return {"factors": [], "prediction": 0}

    payload = sim.build_prediction_payload(emp, logs[0])
    df = pd.DataFrame([payload])
    X = preprocessor.transform(df)

    sv = _shap_explainer.shap_values(X)
    # XGBClassifier returns (n_samples, n_features) array for binary classification
    if hasattr(sv, "__len__") and isinstance(sv, list):
        row = sv[1][0]   # class-1 SHAP values
    else:
        row = sv[0]      # already class-1 for XGBoost binary

    # Build feature name list: numeric in order, then OHE cat columns
    cat_names = preprocessor.named_transformers_["cat"] \
                    .get_feature_names_out(["department"]).tolist()
    all_names = _numeric + cat_names

    pairs = sorted(zip(all_names, row.tolist()), key=lambda x: abs(x[1]), reverse=True)

    factors = []
    for fname, fval in pairs[:10]:
        label = _FEATURE_LABELS.get(fname, fname.replace("_", " ").title())
        factors.append({"feature": fname, "label": label, "shap": round(fval, 4)})

    return {
        "factors": factors,
        "prediction": int(model.predict(X)[0]),
        "base_value": round(float(_shap_explainer.expected_value
                                  if not isinstance(_shap_explainer.expected_value, list)
                                  else _shap_explainer.expected_value[1]), 4),
    }


# ---------------------------------------------------------------------------
# Account suspension
# ---------------------------------------------------------------------------

@app.post("/api/suspend/{employee_id}")
def api_suspend(employee_id: str):
    emp = db.get_employee(employee_id)
    if not emp:
        raise HTTPException(status_code=404, detail="Employee not found")
    db.suspend_employee(employee_id)

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    db.insert_security_event({
        "employee_id": employee_id,
        "event_type":  "account_suspended",
        "detail":      f"Account for {emp['name']} ({emp['department']}) suspended by security admin",
        "query":       "",
        "severity":    "critical",
        "timestamp":   ts,
    })
    db.insert_action_log_single({
        "employee_id":   employee_id,
        "timestamp":     ts,
        "action":        "account_suspended",
        "resource":      "security_admin",
        "resource_dept": emp["department"],
        "is_violation":  1,
        "risk_weight":   1.0,
    })
    return {"status": "suspended", "employee_id": employee_id, "name": emp["name"]}


@app.post("/api/unsuspend/{employee_id}")
def api_unsuspend(employee_id: str):
    emp = db.get_employee(employee_id)
    if not emp:
        raise HTTPException(status_code=404, detail="Employee not found")
    db.unsuspend_employee(employee_id)
    return {"status": "unsuspended", "employee_id": employee_id}


@app.get("/api/employee-status/{employee_id}")
def api_employee_status(employee_id: str):
    emp = db.get_employee(employee_id)
    if not emp:
        raise HTTPException(status_code=404, detail="Employee not found")
    return {
        "employee_id": employee_id,
        "name":        emp["name"],
        "suspended":   bool(emp.get("suspended", 0)),
    }
