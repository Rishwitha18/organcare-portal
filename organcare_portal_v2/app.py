import os
import random
import re
import time
import uuid
from datetime import timedelta
from functools import wraps

from flask import Flask, render_template, request, jsonify, session, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import mysql.connector
from dotenv import load_dotenv

try:
    from cryptography.fernet import Fernet
    FERNET_AVAILABLE = True
except ImportError:
    FERNET_AVAILABLE = False

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "dev-secret-key-change-me")
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=5)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB upload limit

UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg"}

# Optional field-level encryption for medical_history
_enc_key = os.getenv("FIELD_ENCRYPTION_KEY", "").strip()
cipher = Fernet(_enc_key.encode()) if (FERNET_AVAILABLE and _enc_key) else None

# In-memory lockout tracker (use Redis for multi-worker production)
failed_attempts = {}  # { ip: {"count": int, "locked_until": float} }

ROLE_LABELS = {
    "patient": "Module 1",
    "admin": "Module 2",
    "hospital": "Module 3"
}


def encrypt_phi(text):
    if not text or not cipher:
        return text
    return "enc::" + cipher.encrypt(text.encode("utf-8")).decode("utf-8")


def decrypt_phi(text):
    if not text or not cipher or not str(text).startswith("enc::"):
        return text
    try:
        token = str(text)[5:].encode("utf-8")
        return cipher.decrypt(token).decode("utf-8")
    except Exception:
        return "[Encrypted / Key Mismatch]"


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def get_db_connection():
    return mysql.connector.connect(
        host=os.getenv("DB_HOST", "localhost"),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD", ""),
        database=os.getenv("DB_NAME", "organcare_db")
    )


def log_audit(attempted_user, module_name, ip_addr, status):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO audit_logs (attempted_user, module_targeted, ip_address, status) VALUES (%s, %s, %s, %s)",
            (attempted_user or "Unknown", module_name, ip_addr, status)
        )
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"[AUDIT LOG ERROR] {e}")


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Unauthorized. Please log in."}), 401
        return f(*args, **kwargs)
    return decorated


def role_required(allowed_roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if "user_id" not in session:
                return jsonify({"error": "Unauthorized. Please log in."}), 401
            if session.get("role") not in allowed_roles:
                return jsonify({"error": "Forbidden. Insufficient role permissions."}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator


# ===================== PAGE ROUTE =====================
@app.route("/")
def index():
    return render_template("index.html")


# ===================== AUTH & REGISTRATION APIs =====================
@app.route("/api/captcha", methods=["GET"])
def get_captcha():
    num1 = random.randint(1, 20)
    num2 = random.randint(1, 10)
    session["captcha_answer"] = num1 + num2
    return jsonify({"question": f"{num1} + {num2} = ?"})


@app.route("/api/register", methods=["POST"])
def api_register():
    ip_addr = request.remote_addr or "127.0.0.1"
    data = request.get_json() or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    role = (data.get("role") or "patient").strip().lower()

    if role not in ["patient", "hospital", "admin"]:
        return jsonify({"error": "Invalid role selected."}), 400
    if not re.match(r"^[A-Za-z0-9_.-]{3,32}$", username):
        return jsonify({"error": "Username must be 3-32 characters (letters, numbers, _, ., -)."}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters long."}), 400

    pw_hash = generate_password_hash(password)
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s)",
            (username, pw_hash, role)
        )
        conn.commit()
        cursor.close()
        conn.close()
        log_audit(username, ROLE_LABELS.get(role, "Module 1"), ip_addr, f"REGISTERED ({role})")
        return jsonify({"message": f"Account '{username}' created! You can now log in."}), 201
    except mysql.connector.IntegrityError:
        return jsonify({"error": "That User Identifier is already registered."}), 409
    except Exception as e:
        return jsonify({"error": f"Registration failed: {e}"}), 500


@app.route("/api/login", methods=["POST"])
def api_login():
    ip_addr = request.remote_addr or "127.0.0.1"
    now = time.time()

    tracker = failed_attempts.get(ip_addr, {"count": 0, "locked_until": 0})
    if tracker["locked_until"] > now:
        remaining = int(tracker["locked_until"] - now)
        return jsonify({"error": f"Account temporarily locked. Wait {remaining}s.", "locked_seconds": remaining}), 429

    data = request.get_json() or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    requested_role = (data.get("role") or "patient").strip().lower()
    captcha_input = data.get("captcha")
    module_label = ROLE_LABELS.get(requested_role, "Module 1")

    expected = session.get("captcha_answer")
    if expected is None or str(captcha_input).strip() != str(expected):
        log_audit(username, module_label, ip_addr, "FAILED - Invalid CAPTCHA")
        return jsonify({"error": "CAPTCHA verification failed! Please calculate correctly."}), 400

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT id, username, password_hash, role FROM users WHERE LOWER(username) = LOWER(%s)", (username,))
    user = cursor.fetchone()
    cursor.close()
    conn.close()

    if not user or not check_password_hash(user["password_hash"], password):
        tracker["count"] += 1
        err_msg = "Incorrect User Identifier!" if not user else "Incorrect password!"
        log_audit(username, module_label, ip_addr, f"FAILED - {err_msg}")

        if tracker["count"] >= 3:
            tracker["locked_until"] = now + 30
            failed_attempts[ip_addr] = tracker
            return jsonify({"error": "Too many failed attempts! Portal locked for 30s.", "locked_seconds": 30}), 429

        failed_attempts[ip_addr] = tracker
        remaining_attempts = 3 - tracker["count"]
        return jsonify({"error": f"{err_msg} ({remaining_attempts} attempts remaining before lockout)"}), 401

    # Always trust the DB-backed role (never the client-submitted role)
    db_role = user["role"]
    if requested_role != db_role:
        log_audit(user["username"], module_label, ip_addr, f"FAILED - Role mismatch (account is {db_role})")
        return jsonify({"error": f"This account is registered under {ROLE_LABELS.get(db_role, db_role)}. Please select that role card."}), 403

    failed_attempts[ip_addr] = {"count": 0, "locked_until": 0}
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["user"] = user["username"]
    session["role"] = db_role
    log_audit(user["username"], ROLE_LABELS.get(db_role, "Module 1"), ip_addr, "SUCCESSFUL")

    return jsonify({
        "message": "Authentication successful",
        "username": user["username"],
        "role": db_role,
        "module_label": ROLE_LABELS.get(db_role, "Module 1")
    })


@app.route("/api/logout", methods=["POST"])
def api_logout():
    if "user" in session:
        log_audit(session["user"], ROLE_LABELS.get(session.get("role"), "Portal"), request.remote_addr or "127.0.0.1", "LOGOUT")
    session.clear()
    return jsonify({"message": "Logged out successfully"})


@app.route("/api/session", methods=["GET"])
def api_session():
    if "user_id" in session:
        return jsonify({
            "authenticated": True,
            "username": session["user"],
            "role": session["role"],
            "module_label": ROLE_LABELS.get(session["role"], "Module 1")
        })
    return jsonify({"authenticated": False}), 200


# ===================== ORGAN REQUEST APIs (Modules 1 & 2) =====================
@app.route("/api/requests", methods=["GET"])
@login_required
def get_requests():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    # Patients only see their own submitted requests
    if session["role"] == "patient":
        cursor.execute(
            "SELECT * FROM organ_requests WHERE owner_user_id = %s ORDER BY id DESC",
            (session["user_id"],)
        )
    else:
        cursor.execute("SELECT * FROM organ_requests ORDER BY id DESC")

    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    for r in rows:
        r["medical_history"] = decrypt_phi(r.get("medical_history"))
    return jsonify(rows)


@app.route("/api/requests", methods=["POST"])
@role_required(["patient"])
def create_request():
    # Supports multipart/form-data (with optional medical report) or JSON
    if request.content_type and "multipart/form-data" in request.content_type:
        name = (request.form.get("name") or "").strip()
        organ = (request.form.get("organ") or "").strip()
        blood = (request.form.get("blood") or "").strip()
        history = (request.form.get("history") or "").strip()
        uploaded = request.files.get("report")
    else:
        data = request.get_json() or {}
        name = (data.get("name") or "").strip()
        organ = (data.get("organ") or "").strip()
        blood = (data.get("blood") or "").strip()
        history = (data.get("history") or "").strip()
        uploaded = None

    if not all([name, organ, blood, history]):
        return jsonify({"error": "All required fields must be filled."}), 400

    saved_filename = None
    if uploaded and uploaded.filename:
        if not allowed_file(uploaded.filename):
            return jsonify({"error": "Only PDF, PNG, JPG, or JPEG reports are allowed."}), 400
        ext = secure_filename(uploaded.filename).rsplit(".", 1)[1].lower()
        saved_filename = f"{uuid.uuid4().hex}.{ext}"
        uploaded.save(os.path.join(UPLOAD_FOLDER, saved_filename))

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        """INSERT INTO organ_requests
           (owner_user_id, patient_name, organ, blood_group, medical_history, report_filename, priority, doctor_verified, govt_status, cert_no, status)
           VALUES (%s, %s, %s, %s, %s, %s, 'NORMAL', FALSE, 'PENDING_DOCTOR', '', 'PENDING_DOCTOR')""",
        (session["user_id"], name, organ, blood, encrypt_phi(history), saved_filename)
    )
    conn.commit()
    new_id = cursor.lastrowid
    cursor.close()
    conn.close()

    log_audit(session["user"], "Module 1", request.remote_addr or "127.0.0.1", f"CREATED REQ-{new_id}")
    return jsonify({"message": f"Organ Request REQ-{new_id} submitted successfully!", "id": new_id}), 201


@app.route("/api/requests/<int:req_id>/report", methods=["GET"])
@login_required
def download_report(req_id):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT owner_user_id, report_filename FROM organ_requests WHERE id = %s", (req_id,))
    row = cursor.fetchone()
    cursor.close()
    conn.close()

    if not row or not row.get("report_filename"):
        return jsonify({"error": "Report not found."}), 404
    if session["role"] == "patient" and row["owner_user_id"] != session["user_id"]:
        return jsonify({"error": "Forbidden."}), 403

    log_audit(session["user"], ROLE_LABELS.get(session["role"], "Portal"), request.remote_addr or "127.0.0.1", f"VIEWED REPORT REQ-{req_id}")
    return send_from_directory(UPLOAD_FOLDER, row["report_filename"], as_attachment=True)


@app.route("/api/requests/<int:req_id>/verify", methods=["PUT"])
@role_required(["admin"])
def verify_doctor(req_id):
    data = request.get_json() or {}
    priority = data.get("priority", "NORMAL")
    notes = (data.get("notes") or "").strip()
    if priority not in ["NORMAL", "HIGH", "EMERGENCY"]:
        return jsonify({"error": "Invalid priority level"}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        """UPDATE organ_requests
           SET priority = %s, doctor_notes = %s, doctor_verified = TRUE, govt_status = 'PENDING_GOVT', status = 'PENDING_GOVT'
           WHERE id = %s""",
        (priority, notes or None, req_id)
    )
    conn.commit()
    cursor.close()
    conn.close()

    log_audit(session["user"], "Module 2", request.remote_addr or "127.0.0.1", f"VERIFIED REQ-{req_id} ({priority})")
    return jsonify({"message": f"Request REQ-{req_id} medically verified with {priority} priority."})


@app.route("/api/requests/<int:req_id>/approve", methods=["PUT"])
@role_required(["admin"])
def approve_govt(req_id):
    data = request.get_json() or {}
    cert_no = (data.get("cert_no") or "").strip() or f"GOVT-AUTH-2026-{random.randint(1000, 9999)}"

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        """UPDATE organ_requests
           SET govt_status = 'APPROVED_GOVT', cert_no = %s, status = 'APPROVED_GOVT'
           WHERE id = %s AND doctor_verified = TRUE""",
        (cert_no, req_id)
    )
    conn.commit()
    cursor.close()
    conn.close()

    log_audit(session["user"], "Module 2", request.remote_addr or "127.0.0.1", f"APPROVED REQ-{req_id} ({cert_no})")
    return jsonify({"message": f"Government Legal Clearance Certificate ({cert_no}) granted for REQ-{req_id}."})


# ===================== INVENTORY APIs (Module 3) =====================
@app.route("/api/inventory", methods=["GET"])
@role_required(["hospital", "admin"])
def get_inventory():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM organ_inventory ORDER BY created_at DESC")
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return jsonify(rows)


@app.route("/api/inventory", methods=["POST"])
@role_required(["hospital"])
def add_inventory():
    data = request.get_json() or {}
    organ = (data.get("organ") or "").strip()
    blood = (data.get("blood") or "").strip()
    hospital = (data.get("hospital") or "").strip()
    donor = (data.get("donor") or "").strip()

    if not all([organ, blood, hospital, donor]):
        return jsonify({"error": "All fields are required."}), 400

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM organ_inventory")
    count = cursor.fetchone()[0]
    org_id = f"ORG-{501 + count}"

    cursor.execute(
        """INSERT INTO organ_inventory (id, organ, blood_group, hospital_name, donor_source, available)
           VALUES (%s, %s, %s, %s, %s, TRUE)""",
        (org_id, organ, blood, hospital, donor)
    )
    conn.commit()
    cursor.close()
    conn.close()

    log_audit(session["user"], "Module 3", request.remote_addr or "127.0.0.1", f"ADDED INVENTORY {org_id}")
    return jsonify({"message": f"Organ {org_id} availability registered successfully!", "id": org_id}), 201


# ===================== AUDIT LOG API (Admin Only) =====================
@app.route("/api/audit-logs", methods=["GET"])
@role_required(["admin"])
def get_audit_logs():
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT timestamp, attempted_user, module_targeted, ip_address, status FROM audit_logs ORDER BY id DESC LIMIT 20")
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    for row in rows:
        if row.get("timestamp"):
            row["timestamp"] = row["timestamp"].strftime("%H:%M:%S %Y-%m-%d")
    return jsonify(rows)


if __name__ == "__main__":
    app.run(debug=False, port=5000)
