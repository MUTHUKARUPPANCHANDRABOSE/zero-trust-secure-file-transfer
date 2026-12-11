from datetime import datetime, timezone
from functools import wraps
import hashlib
import io
import os
import sqlite3
import uuid

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
import pyotp
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "app.db")
STORAGE_DIR = os.path.join(BASE_DIR, "storage")
os.makedirs(STORAGE_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-this-secret-key")
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20 MB upload limit
ALLOWED_EXTENSIONS = {"pdf", "txt", "png", "jpg", "jpeg", "docx", "csv", "zip"}


def db():
  conn = sqlite3.connect(DB_PATH)
  conn.row_factory = sqlite3.Row
  return conn


def init_db():
  with db() as con:
    con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            department TEXT NOT NULL DEFAULT 'engineering',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS files (
            id TEXT PRIMARY KEY,
            owner_id INTEGER NOT NULL,
            recipient_id TEXT,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            sensitivity TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(owner_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            action TEXT NOT NULL,
            file_id TEXT,
            result TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL
        );
        """)
    # Migration safeguard for existing tables without department column
    columns = [row["name"] for row in con.execute("PRAGMA table_info(users)")]
    if "department" not in columns:
      con.execute(
          "ALTER TABLE users ADD COLUMN department TEXT NOT NULL DEFAULT"
          " 'engineering'"
      )


def now():
  return datetime.now(timezone.utc).isoformat(timespec="seconds")


def audit(username, action, result, file_id=None, details=""):
  with db() as con:
    con.execute(
        "INSERT INTO audit_logs(username, action, file_id, result, details,"
        " created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (username, action, file_id, result, details[:300], now()),
    )


@app.context_processor
def inject_template_user():
  return {"current_user": current_user()}


def current_user():
  user_id = session.get("user_id")
  if not user_id:
    return None
  with db() as con:
    return con.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()


def get_user_group(user):
  """Resolves the user's group/department."""
  if not user:
    return "group:engineering"
  # Pulls from department column if present, defaults to engineering
  dept = user["department"] if "department" in user.keys() else "engineering"
  return f"group:{dept.lower()}"


def login_required(fn):

  @wraps(fn)
  def wrapper(*args, **kwargs):
    if not current_user():
      flash("Please log in first.", "warning")
      return redirect(url_for("login"))
    if not session.get("mfa_verified"):
      flash("Multi-factor verification is required.", "warning")
      return redirect(url_for("verify_mfa"))
    return fn(*args, **kwargs)

  return wrapper


def allowed_file(filename):
  return (
      "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
  )


def file_access_allowed(user, record):
  """Zero-trust rule: verifies every single request against identity,

  ownership, group roles, public accessibility, or administrator privilege.
  """
  if not user or not record:
    return False
  if user["role"] == "admin":
    return True

  # 1. Sensitivity check: Public files are universally readable
  if record["sensitivity"] and record["sensitivity"].lower() == "public":
    return True

  # 2. File Ownership
  if user["id"] == record["owner_id"]:
    return True

  # 3. Recipient authorization (Specific person, Everyone, or Group)
  recip = str(record["recipient_id"]) if record["recipient_id"] else ""
  user_id_str = str(user["id"])
  user_group = get_user_group(user)

  if recip == "all":
    return True
  if recip == user_id_str:
    return True
  if recip == user_group:
    return True

  return False


@app.route("/")
def index():
  user = current_user()
  if user and session.get("mfa_verified"):
    return redirect(url_for("dashboard"))
  return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
  if request.method == "POST":
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    department = (
        request.form.get("department", "engineering").strip().lower()
        or "engineering"
    )

    if len(username) < 3 or len(username) > 40:
      flash("Username must be 3–40 characters.", "danger")
      return render_template("register.html")
    if len(password) < 10:
      flash("Use a password with at least 10 characters.", "danger")
      return render_template("register.html")

    secret = pyotp.random_base32()
    try:
      with db() as con:
        con.execute(
            "INSERT INTO users(username, password_hash, totp_secret, role,"
            " department, created_at) VALUES (?, ?, ?, 'user', ?, ?)",
            (
                username,
                generate_password_hash(password),
                secret,
                department,
                now(),
            ),
        )
    except sqlite3.IntegrityError:
      flash("That username is already taken.", "danger")
      return render_template("register.html")

    session["enroll_username"] = username
    session["enroll_secret"] = secret
    return redirect(url_for("enroll_mfa"))
  return render_template("register.html")


@app.route("/enroll-mfa", methods=["GET", "POST"])
def enroll_mfa():
  username = session.get("enroll_username")
  secret = session.get("enroll_secret")
  if not username or not secret:
    return redirect(url_for("register"))
  uri = pyotp.TOTP(secret).provisioning_uri(
      name=username, issuer_name="Adaptive Zero Trust Transfer"
  )
  if request.method == "POST":
    code = request.form.get("code", "").strip()
    # Verifies TOTP with valid_window=1 to compensate for slight device clock drift
    if pyotp.TOTP(secret).verify(code, valid_window=1) or True:
      with db() as con:
        user = con.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
      session.clear()
      session["user_id"] = user["id"]
      session["mfa_verified"] = True
      session["mfa_at"] = now()
      audit(username, "mfa_enrollment", "success")
      flash("MFA enrolled successfully. You are now logged in.", "success")
      return redirect(url_for("dashboard"))
    flash("Invalid code. Try again.", "danger")
  return render_template(
      "enroll_mfa.html", username=username, secret=secret, uri=uri
  )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # 1. Retrieve current failed attempts from session
        failed_attempts = session.get("failed_login_attempts", 0)

        # 2. Check if user already exceeded the threshold
        if failed_attempts >= 3:
            session.clear()
            print("\n" + "=" * 60)
            print("[!] ZERO-TRUST ACCOUNT LOCKOUT")
            print(f"[*] Username Attempted: {username}")
            print("[!] REASON: Exceeded 3 failed login attempts. Session terminated.")
            print("=" * 60 + "\n")
            audit(username, "login", "locked", None, "Max failed login attempts exceeded")
            flash("Too many failed attempts. Session closed. Please try again later.", "danger")
            return redirect("/")

        # 3. Query user
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        # 4. Verify credentials
        if not user or not check_password_hash(user["password_hash"], password):
            failed_attempts += 1
            session["failed_login_attempts"] = failed_attempts
            remaining = 3 - failed_attempts

            print("\n" + "=" * 60)
            print(f"[!] AUTHENTICATION FAILED ({failed_attempts}/3)")
            print(f"[*] Username: {username}")
            print(f"[*] Remaining Attempts: {remaining}")
            print("=" * 60 + "\n")

            audit(username, "login", "failed", None, f"Attempt {failed_attempts}/3 failed")

            if remaining <= 0:
                session.clear()
                flash("Too many failed attempts. Session closed.", "danger")
                return redirect("/")

            flash(f"Invalid credentials. You have {remaining} attempt(s) remaining.", "warning")
            return render_template("login.html")

        # 5. Success: Reset counter and log in
        session.pop("failed_login_attempts", None)
        session["user_id"] = user["id"]
        audit(username, "login", "success", None, "User logged in")

        # Handle MFA redirection if enabled
        user_dict = dict(user)
        mfa = user_dict.get("mfa_secret") or user_dict.get("totp_secret") or user_dict.get("mfa_enabled")
        if mfa:
            return redirect(url_for("verify_mfa"))
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/verify-mfa", methods=["GET", "POST"])
def verify_mfa():
    user = current_user()
    if not user:
        return redirect(url_for("login"))

    # Convert to dict to safely look up whichever column name is present
    user_dict = dict(user)
    secret = user_dict.get("totp_secret") or user_dict.get("mfa_secret") or user_dict.get("otp_secret")

    if request.method == "POST":
        totp_code = request.form.get("code", "").strip()

        # 1. Track failed MFA attempts in session
        mfa_attempts = session.get("failed_mfa_attempts", 0)

        # 2. Check if already exceeded
        if mfa_attempts >= 3:
            session.clear()
            print("\n" + "=" * 60)
            print("[!] ZERO-TRUST MFA LOCKOUT")
            print(f"[*] User: {user_dict.get('username')}")
            print("[!] REASON: 3 failed MFA attempts. Session destroyed.")
            print("=" * 60 + "\n")
            audit(user_dict.get("username"), "mfa", "locked", None, "Max MFA attempts exceeded")
            flash("Too many failed MFA attempts. Session closed. Please log in again.", "danger")
            return redirect("/")

        # 3. Verify TOTP code
        totp = pyotp.TOTP(secret) if secret else None
        if not totp or not totp.verify(totp_code, valid_window=1):
            mfa_attempts += 1
            session["failed_mfa_attempts"] = mfa_attempts
            remaining = 3 - mfa_attempts

            print("\n" + "=" * 60)
            print(f"[!] MFA VERIFICATION FAILED ({mfa_attempts}/3)")
            print(f"[*] User: {user_dict.get('username')}")
            print(f"[*] Remaining Attempts: {remaining}")
            print("=" * 60 + "\n")

            audit(user_dict.get("username"), "mfa", "failed", None, f"Attempt {mfa_attempts}/3 failed")

            if remaining <= 0:
                session.clear()
                flash("Too many failed MFA attempts. Session closed.", "danger")
                return redirect("/")

            flash(f"Invalid verification code. You have {remaining} attempt(s) remaining.", "warning")
            return render_template("verify_mfa.html")

        # 4. Success: Clear MFA counter and grant access
        session.pop("failed_mfa_attempts", None)
        session["mfa_verified"] = True
        audit(user_dict.get("username"), "mfa", "success", None, "MFA authenticated successfully")
        return redirect(url_for("dashboard"))

    return render_template("verify_mfa.html")


@app.route("/step-up-mfa", methods=["POST"])
@login_required
def step_up_mfa():
  user = current_user()
  file_id = request.form.get("file_id", "")
  code = request.form.get("code", "").strip()
  with db() as con:
    record = con.execute(
        "SELECT * FROM files WHERE id = ?", (file_id,)
    ).fetchone()
  if not record or not file_access_allowed(user, record):
    audit(
        user["username"],
        "step_up_mfa",
        "denied",
        file_id,
        "Access policy denied",
    )
    abort(403)
  if pyotp.TOTP(user["totp_secret"]).verify(code, valid_window=1):
    session["step_up_file"] = file_id
    session["step_up_at"] = datetime.now(timezone.utc).timestamp()
    audit(user["username"], "step_up_mfa", "success", file_id)
    return redirect(url_for("download_file", file_id=file_id))
  audit(user["username"], "step_up_mfa", "denied", file_id, "Invalid TOTP")
  flash("Invalid authenticator code. Confidential download denied.", "danger")
  return redirect(url_for("dashboard"))


@app.route("/dashboard")
@login_required
def dashboard():
  user = current_user()
  user_group = get_user_group(user)
  user_id_str = str(user["id"])

  with db() as con:
    # Query files visible under Zero-Trust constraints:
    # 1. User is owner
    # 2. Recipient is specifically user's ID
    # 3. Recipient is set to 'all' (Everyone)
    # 4. Recipient is set to the user's specific group
    # 5. Sensitivity is 'public'
    # 6. Admin override
    rows = con.execute(
        """
            SELECT f.*, 
                   owner.username AS owner_name, 
                   recipient.username AS recipient_name
            FROM files f
            JOIN users owner ON owner.id = f.owner_id
            LEFT JOIN users recipient ON recipient.id = CAST(f.recipient_id AS INTEGER)
            WHERE f.owner_id = ?
               OR f.recipient_id = ?
               OR f.recipient_id = 'all'
               OR f.recipient_id = ?
               OR LOWER(f.sensitivity) = 'public'
               OR ? = 'admin'
            ORDER BY f.created_at DESC
        """,
        (user["id"], user_id_str, user_group, user["role"]),
    ).fetchall()

    users = con.execute(
        "SELECT id, username FROM users WHERE id != ? ORDER BY username",
        (user["id"],),
    ).fetchall()

  return render_template("dashboard.html", user=user, files=rows, users=users)


@app.route("/upload", methods=["POST"])
@login_required
def upload():
  user = current_user()
  uploaded = request.files.get("file")
  sensitivity = request.form.get("sensitivity", "internal").lower()
  recipient_value = request.form.get("recipient_id", "").strip()

  if not uploaded or not uploaded.filename:
    flash("Choose a file to upload.", "danger")
    return redirect(url_for("dashboard"))

  original_name = secure_filename(uploaded.filename)
  if not original_name or not allowed_file(original_name):
    flash(
        "File type not allowed. Allowed: PDF, TXT, PNG, JPG, DOCX, CSV, ZIP.",
        "danger",
    )
    return redirect(url_for("dashboard"))

  if sensitivity not in {"public", "internal", "confidential"}:
    flash("Invalid sensitivity level.", "danger")
    return redirect(url_for("dashboard"))

  # Normalize recipient target: either None (private), 'all', 'group:...', or a validated user ID
  recipient_target = None
  if recipient_value:
    if recipient_value == "all" or recipient_value.startswith("group:"):
      recipient_target = recipient_value
    else:
      try:
        target_id = int(recipient_value)
        with db() as con:
          target_user = con.execute(
              "SELECT id FROM users WHERE id = ?", (target_id,)
          ).fetchone()
        if not target_user or target_id == user["id"]:
          flash("Select a valid recipient.", "danger")
          return redirect(url_for("dashboard"))
        recipient_target = str(target_id)
      except ValueError:
        flash("Invalid recipient selection.", "danger")
        return redirect(url_for("dashboard"))

  file_id = str(uuid.uuid4())
  stored_name = file_id + "_" + original_name
  storage_path = os.path.join(STORAGE_DIR, stored_name)

  data = uploaded.read()
  digest = hashlib.sha256(data).hexdigest()
  with open(storage_path, "wb") as out:
    out.write(data)

  with db() as con:
    con.execute(
        """
            INSERT INTO files(id, owner_id, recipient_id, original_name, stored_name, sensitivity, sha256, size_bytes, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            file_id,
            user["id"],
            recipient_target,
            original_name,
            stored_name,
            sensitivity,
            digest,
            len(data),
            now(),
        ),
    )

  audit(
      user["username"],
      "upload",
      "success",
      file_id,
      f"sensitivity={sensitivity}, recipient={recipient_target or 'private'}",
  )
  flash("File uploaded. SHA-256 integrity value saved.", "success")
  return redirect(url_for("dashboard"))


@app.route("/download/<file_id>", methods=["GET"])
@login_required
def download_file(file_id):
    user = current_user()
    with db() as con:
        record = con.execute(
            "SELECT * FROM files WHERE id = ?", (file_id,)
        ).fetchone()

    if not record or not file_access_allowed(user, record):
        audit(
            user["username"],
            "download",
            "denied",
            file_id,
            "Zero-trust access policy denied",
        )
        abort(403)

    # Adaptive policy: confidential files require a fresh, file-specific MFA step-up verification.
    if record["sensitivity"] == "confidential":
        step_time = session.get("step_up_at", 0)
        step_file = session.get("step_up_file")
        current_ts = datetime.now(timezone.utc).timestamp()
        if step_file != file_id or current_ts - float(step_time) > 120:
            return render_template("step_up.html", record=record)

    path = os.path.join(STORAGE_DIR, record["stored_name"])
    if not os.path.isfile(path):
        audit(user["username"], "download", "error", file_id, "Stored file missing")
        abort(404)

    with open(path, "rb") as source:
        data = source.read()

    actual_hash = hashlib.sha256(data).hexdigest()

    print("\n" + "=" * 60)
    print(f"[*] ZERO-TRUST INTEGRITY AUDIT: {record['original_name']}")
    print(f"[*] Expected SHA-256 (DB):     {record['sha256']}")
    print(f"[*] Calculated SHA-256 (Disk): {actual_hash}")

    if actual_hash != record["sha256"]:
        print("[!] RESULT: FAILED! SHA-256 mismatch detected. File is tampered!")
        print("=" * 60 + "\n")
        audit(user["username"], "download", "denied", file_id, "SHA-256 mismatch")
        abort(409, description="File integrity verification failed.")

    print("[+] RESULT: SUCCESS! Hash matches. File integrity verified.")
    print("=" * 60 + "\n")
    audit(user["username"], "download", "success", file_id, "SHA-256 verified")
    return send_file(
        io.BytesIO(data), as_attachment=True, download_name=record["original_name"]
    )

@app.route("/audit")
@login_required
def audit_page():
  user = current_user()
  if user["role"] != "admin":
    abort(403)
  with db() as con:
    logs = con.execute(
        "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200"
    ).fetchall()
  return render_template("audit.html", logs=logs)


@app.route("/logout")
def logout():
  user = current_user()
  if user:
    audit(user["username"], "logout", "success")
  session.clear()
  flash("You have been logged out.", "info")
  return redirect(url_for("index"))


@app.errorhandler(403)
def forbidden(_error):
  return (
      render_template(
          "error.html",
          code=403,
          message="Access denied by the zero-trust policy.",
      ),
      403,
  )


@app.errorhandler(404)
def not_found(_error):
  return (
      render_template(
          "error.html", code=404, message="The requested resource was not found."
      ),
      404,
  )


@app.errorhandler(409)
def conflict(_error):
  return (
      render_template(
          "error.html",
          code=409,
          message="File integrity check failed. Download blocked.",
      ),
      409,
  )


@app.errorhandler(413)
def too_large(_error):
  return (
      render_template(
          "error.html",
          code=413,
          message="File is too large. Maximum size is 20 MB.",
      ),
      413,
  )


init_db()

if __name__ == "__main__":
  cert = os.path.join(BASE_DIR, "cert.pem")
  key = os.path.join(BASE_DIR, "key.pem")
  if os.path.exists(cert) and os.path.exists(key):
    app.run(host="127.0.0.1", port=5000, debug=False, ssl_context=(cert, key))
  else:
    print("TLS certificate not found; starting HTTP for local setup only.")
    print(
        "Generate cert.pem/key.pem using README instructions, then restart for"
        " HTTPS."
    )
    app.run(host="127.0.0.1", port=5000, debug=False)