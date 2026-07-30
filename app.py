from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    send_file
)

import os
import json
import smtplib
from email.mime.text import MIMEText
from datetime import datetime

import joblib
import pandas as pd
from werkzeug.utils import secure_filename

from attack_info import get_attack_info
import database
from report_pdf import build_scan_report_pdf

# ==========================================
# Flask Configuration
# ==========================================

app = Flask(__name__)
app.secret_key = "cybershield_secret_key"

UPLOAD_FOLDER = "uploads"
DEMO_DATASET = os.path.join("dataset", "demo_network.csv")

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

database.init_db()

# ==========================================
# Load Machine Learning Model
# ==========================================
#
# NOTE ON THE MODEL SWAP:
# The original model/cyber_model.pkl was trained on the binary
# "label" column (0 = normal, 1 = attack) -- it can only say
# "attack or not", it was never trained to recognise attack
# TYPES. The app previously fed its 0/1 output into the
# attack_cat encoder, which produced a meaningless category name
# every time ("Analysis" or "Backdoor" no matter what actually
# happened).
#
# model/cyber_model_multiclass.pkl is a new Random Forest trained
# the same way (same algorithm, same features) but on the real
# attack_cat column, so it can genuinely predict a specific
# category. The original binary model files are left untouched
# in case you still want them for anything else.
# ==========================================

model = joblib.load("model/cyber_model_multiclass.pkl")
label_encoders = joblib.load("model/label_encoders_multiclass.pkl")

with open("model/feature_defaults.json") as f:
    FEATURE_DEFAULTS = json.load(f)

# Below this confidence (%), a prediction is flagged "Needs Review" instead
# of a hard Safe/Threat call -- the model is telling us it isn't sure, and
# that uncertainty is worth surfacing rather than hiding behind a confident-
# looking badge.
CONFIDENCE_THRESHOLD = 60.0

# In-memory store for the most recently completed scan (single-admin
# project, so a simple process-wide variable is enough -- no need for
# session cookies to carry potentially hundreds of system rows).
LATEST_SCAN = {
    "systems": [],
    "source": None
}


# ==========================================
# Email Alerts (optional -- safe if unconfigured)
# ==========================================

EMAIL_ENABLED = os.environ.get("CYBERSHIELD_EMAIL_ENABLED", "false").lower() == "true"
EMAIL_HOST = os.environ.get("CYBERSHIELD_EMAIL_HOST", "smtp.gmail.com")
EMAIL_PORT = int(os.environ.get("CYBERSHIELD_EMAIL_PORT", "587"))
EMAIL_USER = os.environ.get("CYBERSHIELD_EMAIL_USER", "")
EMAIL_PASS = os.environ.get("CYBERSHIELD_EMAIL_PASS", "")
EMAIL_TO = os.environ.get("CYBERSHIELD_EMAIL_TO", "")


def send_email_alert(system):
    """
    Send an alert email for one detected threat.
    Does nothing (and never raises) unless email is explicitly
    configured via environment variables -- this keeps the demo
    from crashing on a machine with no mail credentials set up.

    To enable, set these environment variables before running app.py:
        CYBERSHIELD_EMAIL_ENABLED=true
        CYBERSHIELD_EMAIL_HOST=smtp.gmail.com
        CYBERSHIELD_EMAIL_PORT=587
        CYBERSHIELD_EMAIL_USER=your_email@gmail.com
        CYBERSHIELD_EMAIL_PASS=your_app_password
        CYBERSHIELD_EMAIL_TO=alert_recipient@example.com
    """
    if not EMAIL_ENABLED or not EMAIL_USER or not EMAIL_PASS or not EMAIL_TO:
        return

    info = get_attack_info(system["attack"])
    body = (
        f"System: {system['name']}\n"
        f"Attack Type: {system['attack']}\n"
        f"Time: {system['detected_at']}\n\n"
        f"Recommended Precautions:\n- " + "\n- ".join(info["precautions"])
    )

    msg = MIMEText(body)
    msg["Subject"] = f"[CyberShield AI] Threat Detected on {system['name']}"
    msg["From"] = EMAIL_USER
    msg["To"] = EMAIL_TO

    try:
        with smtplib.SMTP(EMAIL_HOST, EMAIL_PORT) as server:
            server.starttls()
            server.login(EMAIL_USER, EMAIL_PASS)
            server.send_message(msg)
    except Exception as e:
        print("Email alert failed (non-fatal):", e)


# ==========================================
# Shared prediction pipeline
# ==========================================

def run_prediction(df, source_label):
    """
    Takes a raw dataframe (must contain the model's required feature
    columns plus proto/service/state as text), runs the multiclass
    model, maps each row to a monitored system (PC-001, PC-002, ...),
    saves scan history to SQLite, updates the session KPI stats,
    fires email alerts for detected threats, and stores the full
    result in LATEST_SCAN for the dashboard to display.

    Returns (systems_list, error_message_or_None).
    """
    required_columns = list(model.feature_names_in_)
    missing_columns = [c for c in required_columns if c not in df.columns]

    if missing_columns:
        return None, "Missing Columns: " + ", ".join(missing_columns)

    df = df.copy()

    for col in ["proto", "service", "state"]:
        encoder = label_encoders[col]
        unknown = set(df[col]) - set(encoder.classes_)

        if unknown:
            return None, f"Unknown values found in '{col}': " + ", ".join(map(str, unknown))

        df[col] = encoder.transform(df[col])

    X = df[required_columns]

    predictions = model.predict(X)
    probabilities = model.predict_proba(X)

    prediction_names = label_encoders["attack_cat"].inverse_transform(predictions)
    confidences = probabilities[range(len(predictions)), predictions] * 100

    # cap how many rows become "systems" so a huge CSV doesn't flood the UI
    max_systems = 50
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    systems = []
    for i in range(min(len(df), max_systems)):
        attack_cat = str(prediction_names[i])
        confidence_val = round(float(confidences[i]), 2)
        is_safe = attack_cat == "Normal"

        if confidence_val < CONFIDENCE_THRESHOLD:
            status = "Needs Review"
        elif is_safe:
            status = "Safe"
        else:
            status = "Threat"

        systems.append({
            "id": i + 1,
            "name": f"PC-{i + 1:03d}",
            "status": status,
            "attack": attack_cat,
            "confidence": confidence_val,
            "detected_at": now,
            "info": get_attack_info(attack_cat)
        })

    total = len(prediction_names)
    attack_count = int((prediction_names != "Normal").sum())
    safe_count = int((prediction_names == "Normal").sum())
    attack_percentage = (attack_count / total) * 100 if total else 0

    if attack_percentage >= 70:
        threat = "High"
    elif attack_percentage >= 30:
        threat = "Medium"
    else:
        threat = "Low"

    session["dashboard"] = {
        "total_records": int(total),
        "attack_records": attack_count,
        "safe_records": safe_count,
        "accuracy": 95.87,
        "threat_level": threat,
        "last_upload": source_label,
        "status": "Prediction Completed"
    }

    LATEST_SCAN["systems"] = systems
    LATEST_SCAN["source"] = source_label

    database.save_scan_results(systems, source_label)

    for s in systems:
        if s["status"] == "Threat":
            send_email_alert(s)

    return systems, None


# ==========================================
# Login
# ==========================================

@app.route("/", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username")
        password = request.form.get("password")

        if username == "admin" and password == "admin123":

            session["user"] = username

            flash("Login Successful!", "success")

            return redirect(url_for("dashboard"))

        flash("Invalid Username or Password", "danger")

    return render_template("login.html")


# ==========================================
# Dashboard
# ==========================================

@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect(url_for("login"))

    dashboard_data = session.get("dashboard", {

        "total_records": 0,
        "attack_records": 0,
        "safe_records": 0,
        "accuracy": 95.87,
        "threat_level": "Low",
        "last_upload": "No file uploaded",
        "status": "Waiting for Dataset"

    })

    return render_template(
        "dashboard.html",
        dashboard=dashboard_data,
        systems=LATEST_SCAN["systems"],
        source=LATEST_SCAN["source"]
    )


# ==========================================
# Scan Demo Network (no upload required)
# ==========================================

@app.route("/scan_demo")
def scan_demo():

    if "user" not in session:
        return redirect(url_for("login"))

    if not os.path.exists(DEMO_DATASET):
        flash("Demo dataset not found on server.", "danger")
        return redirect(url_for("dashboard"))

    df = pd.read_csv(DEMO_DATASET)

    systems, error = run_prediction(df, "Demo Network")

    if error:
        flash(error, "danger")
    else:
        flash("Demo Network Scan Completed Successfully!", "success")

    return redirect(url_for("dashboard"))


# ==========================================
# Upload Dataset
# ==========================================

@app.route("/upload_dataset", methods=["POST"])
def upload_dataset():

    if "user" not in session:
        return redirect(url_for("login"))

    file = request.files.get("dataset")

    if not file or file.filename == "":

        flash("Please select a CSV file.", "danger")

        return redirect(url_for("dashboard"))

    filename = secure_filename(file.filename)

    filepath = os.path.join(
        app.config["UPLOAD_FOLDER"],
        filename
    )

    # NOTE: the original code never called file.save() here, so
    # pd.read_csv(filepath) would only succeed if a same-named file
    # happened to already exist in /uploads from a previous run.
    file.save(filepath)

    try:
        df = pd.read_csv(filepath, encoding="utf-8")

    except UnicodeDecodeError:
        try:
            df = pd.read_csv(filepath, encoding="latin1")

        except UnicodeDecodeError:
            df = pd.read_csv(filepath, encoding="cp1252")

    try:
        systems, error = run_prediction(df, filename)

        if error:
            flash(error, "danger")
            return redirect(url_for("dashboard"))

        # keep a copy of the raw results for the download button
        result_path = os.path.join(app.config["UPLOAD_FOLDER"], "prediction_results.csv")
        predictions_col = [s["attack"] for s in systems] + [None] * (len(df) - len(systems))
        df["Prediction"] = predictions_col
        df.to_csv(result_path, index=False)

        flash("Prediction Completed Successfully!", "success")

    except Exception as e:
        print("=" * 50)
        print("ERROR:", e)
        print("=" * 50)
        flash(f"Something went wrong while processing the file: {e}", "danger")

    return redirect(url_for("dashboard"))


# ==========================================
# Attack Knowledge Base
# ==========================================

@app.route("/knowledge_base")
def knowledge_base():

    if "user" not in session:
        return redirect(url_for("login"))

    from attack_info import ATTACK_INFO

    return render_template("knowledge_base.html", attacks=ATTACK_INFO)


# ==========================================
# Alerts / Threat Feed
# ==========================================

@app.route("/alerts")
def alerts():

    if "user" not in session:
        return redirect(url_for("login"))

    records = database.get_alerts()

    return render_template("alerts.html", alerts=records)


# ==========================================
# Analytics / Insights
# ==========================================

@app.route("/analytics")
def analytics():

    if "user" not in session:
        return redirect(url_for("login"))

    stats = database.get_analytics()

    return render_template("analytics.html", stats=stats)


# ==========================================
# Live Network Topology Map
# ==========================================

@app.route("/topology")
def topology():

    if "user" not in session:
        return redirect(url_for("login"))

    return render_template(
        "topology.html",
        systems=LATEST_SCAN["systems"],
        source=LATEST_SCAN["source"]
    )


# ==========================================
# Manual Threat Check (single hand-entered sample)
# ==========================================

# The fields we actually ask a human to fill in -- the rest of the model's
# 41 features are filled from FEATURE_DEFAULTS (training-set medians) so
# the model still gets a complete, valid row.
MANUAL_FIELDS = [
    ("dur", "Duration (sec)"),
    ("spkts", "Source Packets"),
    ("dpkts", "Destination Packets"),
    ("sbytes", "Source Bytes"),
    ("dbytes", "Destination Bytes"),
    ("rate", "Rate"),
    ("sttl", "Source TTL"),
    ("dttl", "Destination TTL"),
    ("sload", "Source Load"),
    ("dload", "Destination Load"),
]


@app.route("/manual_check", methods=["GET", "POST"])
def manual_check():

    if "user" not in session:
        return redirect(url_for("login"))

    result = None

    if request.method == "POST":

        row = dict(FEATURE_DEFAULTS["defaults"])  # start from the medians

        row["proto"] = request.form.get("proto", "tcp")
        row["service"] = request.form.get("service", "-")
        row["state"] = request.form.get("state", "FIN")

        for field, _ in MANUAL_FIELDS:
            value = request.form.get(field, "")
            if value not in ("", None):
                try:
                    row[field] = float(value)
                except ValueError:
                    pass

        df = pd.DataFrame([row])

        systems, error = predict_manual_row(df)

        if error:
            flash(error, "danger")
        else:
            result = systems[0]

    return render_template(
        "manual_check.html",
        fields=MANUAL_FIELDS,
        defaults=FEATURE_DEFAULTS["defaults"],
        proto_options=FEATURE_DEFAULTS["proto_options"],
        service_options=FEATURE_DEFAULTS["service_options"],
        state_options=FEATURE_DEFAULTS["state_options"],
        result=result
    )


def predict_manual_row(df):
    """
    Same prediction logic as run_prediction, but for a single manually
    entered row. Does NOT touch LATEST_SCAN or the dashboard's session
    stats -- a manual spot-check shouldn't overwrite whatever scan is
    currently being displayed on the Dashboard/Network Map. It IS still
    logged to history so there's an audit trail of manual checks.
    """
    required_columns = list(model.feature_names_in_)
    missing_columns = [c for c in required_columns if c not in df.columns]

    if missing_columns:
        return None, "Missing Columns: " + ", ".join(missing_columns)

    df = df.copy()

    for col in ["proto", "service", "state"]:
        encoder = label_encoders[col]
        unknown = set(df[col]) - set(encoder.classes_)

        if unknown:
            return None, f"Unknown values found in '{col}': " + ", ".join(map(str, unknown))

        df[col] = encoder.transform(df[col])

    X = df[required_columns]

    predictions = model.predict(X)
    probabilities = model.predict_proba(X)

    prediction_names = label_encoders["attack_cat"].inverse_transform(predictions)
    confidences = probabilities[range(len(predictions)), predictions] * 100

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    attack_cat = str(prediction_names[0])
    confidence_val = round(float(confidences[0]), 2)
    is_safe = attack_cat == "Normal"

    if confidence_val < CONFIDENCE_THRESHOLD:
        status = "Needs Review"
    elif is_safe:
        status = "Safe"
    else:
        status = "Threat"

    system = {
        "id": 1,
        "name": "MANUAL-CHECK",
        "status": status,
        "attack": attack_cat,
        "confidence": confidence_val,
        "detected_at": now,
        "info": get_attack_info(attack_cat)
    }

    database.save_scan_results([system], "Manual Check")

    if system["status"] == "Threat":
        send_email_alert(system)

    return [system], None


# ==========================================
# Prediction History
# ==========================================

@app.route("/history")
def history():

    if "user" not in session:
        return redirect(url_for("login"))

    records = database.get_history()

    return render_template("history.html", records=records)


# ==========================================
# Download Prediction Results
# ==========================================

@app.route("/download_results")
def download_results():

    if "user" not in session:
        return redirect(url_for("login"))

    result_file = os.path.join(
        app.config["UPLOAD_FOLDER"],
        "prediction_results.csv"
    )

    if os.path.exists(result_file):

        return send_file(
            result_file,
            as_attachment=True
        )

    flash(
        "No prediction results available.",
        "warning"
    )

    return redirect(url_for("dashboard"))


# ==========================================
# Download PDF Scan Report
# ==========================================

@app.route("/download_report")
def download_report():

    if "user" not in session:
        return redirect(url_for("login"))

    if not LATEST_SCAN["systems"]:
        flash("No scan data available yet -- run a scan first.", "warning")
        return redirect(url_for("dashboard"))

    dashboard_data = session.get("dashboard", {})

    report_path = os.path.join(app.config["UPLOAD_FOLDER"], "scan_report.pdf")

    build_scan_report_pdf(
        dashboard_data,
        LATEST_SCAN["systems"],
        LATEST_SCAN["source"],
        report_path
    )

    return send_file(report_path, as_attachment=True, download_name="CyberShield_Scan_Report.pdf")


# ==========================================
# Logout
# ==========================================

@app.route("/logout")
def logout():

    session.clear()

    flash(
        "Logged out successfully.",
        "success"
    )

    return redirect(url_for("login"))


# ==========================================
# Run Flask
# ==========================================

if __name__ == "__main__":

    app.run(
        debug=True
    )
