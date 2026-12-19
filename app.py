import csv
from datetime import datetime
from email.message import EmailMessage
from functools import wraps
import hashlib
import io
import json
import os
import smtplib
import sqlite3
import string
import threading
import time
import urllib.error
import urllib.request

from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-fims-secret-key")

# SQLite database file path inside the FIMS folder
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "fims.db")

# Real-time file watching (watchdog). Scan-only mode is used when it is missing.
try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer

    WATCHDOG_AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependency
    WATCHDOG_AVAILABLE = False

# SMTP settings for email alerts (configure these environment variables to enable mail)
SMTP_HOST = os.environ.get("FIMS_SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("FIMS_SMTP_PORT", "587"))
SMTP_USER = os.environ.get("FIMS_SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("FIMS_SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("FIMS_SMTP_FROM") or SMTP_USER
SMTP_TLS = os.environ.get("FIMS_SMTP_TLS", "1") != "0"

USER_AGENT = "FIMS/1.0 (+file integrity monitor)"

# "page" hashes the downloaded body, "media" compares size/ETag/Last-Modified instead
URL_KINDS = ("page", "media")

AUDIT_ACTIONS = (
    "login",
    "logout",
    "register",
    "add_file",
    "remove_file",
    "remove_all_files",
    "update_baseline",
    "add_url",
    "remove_url",
    "update_url_baseline",
    "scan",
    "settings",
)


def get_db():
    # Create one SQLite connection per request
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 30000")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exception):
    # Close database connection when request finishes
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    # Automatically create all tables with user_id foreign keys
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA foreign_keys = ON")
    # A busy timeout lets the real-time watcher and web requests share the database
    conn.execute("PRAGMA busy_timeout = 30000")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS monitored_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            file_path TEXT NOT NULL,
            baseline_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Safe',
            last_checked TEXT,
            created_at TEXT NOT NULL,
            UNIQUE(user_id, file_path),
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            monitored_file_id INTEGER,
            file_path TEXT NOT NULL,
            result TEXT NOT NULL,
            old_hash TEXT NOT NULL,
            new_hash TEXT,
            scanned_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
            FOREIGN KEY (monitored_file_id) REFERENCES monitored_files (id) ON DELETE SET NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            monitored_file_id INTEGER,
            file_path TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
            FOREIGN KEY (monitored_file_id) REFERENCES monitored_files (id) ON DELETE SET NULL
        )
    """)

    # URLs / websites / direct video links monitored for changes
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS monitored_urls (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            url TEXT NOT NULL,
            kind TEXT NOT NULL DEFAULT 'page',
            baseline_hash TEXT NOT NULL,
            meta TEXT,
            status TEXT NOT NULL DEFAULT 'Safe',
            last_checked TEXT,
            created_at TEXT NOT NULL,
            UNIQUE(user_id, url),
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    """)

    # Audit trail of user actions
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            detail TEXT,
            ip_address TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    """)

    # Lightweight migrations so databases created by older versions keep working
    for table, column, column_type in (
        ("users", "email", "TEXT"),
        ("users", "notify_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("monitored_urls", "kind", "TEXT NOT NULL DEFAULT 'page'"),
        ("monitored_urls", "meta", "TEXT"),
    ):
        existing_columns = {row[1] for row in cursor.execute(f"PRAGMA table_info({table})")}
        if column not in existing_columns:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_type}")

    conn.commit()
    conn.close()


def login_required(view_func):
    # Restrict access to logged-in users only
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapped_view


def compute_sha256(file_path):
    # Read file in 64 KB chunks to compute SHA-256 safely
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def clean_file_path(raw_path):
    # Remove spaces and surrounding single/double quotes from pasted paths
    cleaned = raw_path.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ('"', "'"):
        cleaned = cleaned[1:-1].strip()
    return os.path.normpath(cleaned)


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def normalize_url(raw_url):
    # Add a scheme when the user types only "example.com"
    cleaned = raw_url.strip()
    if cleaned and "://" not in cleaned:
        cleaned = "http://" + cleaned
    return cleaned


def compute_url_hash(url):
    # Download the URL body and hash it so we can detect content changes
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=20) as resp:
        body = resp.read()
    return hashlib.sha256(body).hexdigest()


def fetch_url_metadata(url):
    # Read only the response headers, so big video links are never downloaded
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return headers_to_metadata(resp.headers)
    except urllib.error.HTTPError as err:
        if err.code not in (403, 405, 501):
            raise
    # Some servers reject HEAD requests; ask for the first byte only instead
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Range": "bytes=0-0"}
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return headers_to_metadata(resp.headers)


def headers_to_metadata(headers):
    return {
        "content_type": headers.get("Content-Type", ""),
        "content_length": headers.get("Content-Length", ""),
        "etag": headers.get("ETag", ""),
        "last_modified": headers.get("Last-Modified", ""),
    }


def media_signature(url):
    # Direct video / file links are compared by size + ETag + Last-Modified
    meta = fetch_url_metadata(url)
    if not any((meta["content_length"], meta["etag"], meta["last_modified"])):
        raise ValueError("server returned no size, ETag or Last-Modified header")
    raw = "|".join((meta["content_length"], meta["etag"], meta["last_modified"]))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest(), meta


def evaluate_url(url, kind, old_hash):
    # Returns (result, new_hash, meta, alert_message) for one monitored URL
    try:
        if kind == "media":
            new_hash, meta = media_signature(url)
            label = "size/ETag/Last-Modified"
        else:
            new_hash = compute_url_hash(url)
            meta = None
            label = "content hash"
    except (urllib.error.URLError, ValueError, OSError) as err:
        return "Unreachable", None, None, f"URL could not be reached: {err}"

    if new_hash == old_hash:
        return "Safe", new_hash, meta, None

    return (
        "Modified",
        new_hash,
        meta,
        f"URL {label} changed from {old_hash[:12]}... to {new_hash[:12]}...",
    )


def log_action(action, detail="", user_id=None):
    # Append an entry to the audit trail; a logging failure must not break the action
    try:
        db = get_db()
        db.execute(
            """
            INSERT INTO audit_logs (user_id, action, detail, ip_address, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                user_id if user_id is not None else session.get("user_id"),
                action,
                detail,
                request.remote_addr,
                now_str(),
            ),
        )
        db.commit()
    except sqlite3.Error as err:
        app.logger.warning("Could not write audit log: %s", err)


def send_alert_email(to_email, subject, body):
    # Email alerts need the FIMS_SMTP_* environment variables to be configured
    if not SMTP_HOST or not to_email:
        return False

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = SMTP_FROM
    message["To"] = to_email
    message.set_content(body)

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
            if SMTP_TLS:
                server.starttls()
            if SMTP_USER:
                server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(message)
        return True
    except (smtplib.SMTPException, OSError) as err:
        app.logger.warning("Email alert to %s failed: %s", to_email, err)
        return False


def notify_user(conn, user_id, subject, body):
    # Send a mail alert when the user enabled notifications in Settings
    row = conn.execute(
        "SELECT email, notify_enabled FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if row is None or not row["notify_enabled"] or not row["email"]:
        return False
    return send_alert_email(row["email"], subject, body)


def csv_response(filename, header, rows):
    # Build a downloadable CSV response from a header tuple and row tuples
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    writer.writerows(rows)
    return Response(
        buffer.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


def list_drives():
    # Enumerate available Windows drive letters (fallback to C:\ on other OSes)
    drives = []
    for letter in string.ascii_uppercase:
        root = f"{letter}:\\"
        if os.path.exists(root):
            drives.append(root)
    return drives or ["/"]


def shortcut_paths():
    # Common user folders offered as one-click shortcuts in the file browser
    home = os.path.expanduser("~")
    return {
        "desktop": os.path.normpath(os.path.join(home, "Desktop")),
        "documents": os.path.normpath(os.path.join(home, "Documents")),
        "downloads": os.path.normpath(os.path.join(home, "Downloads")),
        "home": os.path.normpath(home),
    }


def shortcut_entries():
    return [
        {"name": name.capitalize(), "path": path, "is_dir": True, "size": None}
        for name, path in shortcut_paths().items()
        if os.path.isdir(path)
    ]


def drives_payload():
    return {
        "path": "",
        "parent": None,
        "shortcuts": shortcut_entries(),
        "entries": [
            {"name": drive, "path": drive, "is_dir": True, "size": None, "size_label": ""}
            for drive in list_drives()
        ],
    }


def list_directory(path):
    # Return folders first, then files, for the in-app file browser
    entries = []
    with os.scandir(path) as it:
        for entry in it:
            try:
                is_dir = entry.is_dir()
                size = entry.stat().st_size if not is_dir else None
            except OSError:
                is_dir = False
                size = None
            entries.append(
                {
                    "name": entry.name,
                    "path": os.path.normpath(entry.path),
                    "is_dir": is_dir,
                    "size": size,
                }
            )
    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    return entries


def file_size_label(size):
    if size is None:
        return ""
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


@app.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not username or not password:
            flash("Username and password are required.", "danger")
            return render_template("register.html")

        if password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template("register.html")

        db = get_db()
        existing = db.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing:
            flash("Username already exists.", "danger")
            return render_template("register.html")

        # Hash password with Werkzeug before saving
        pw_hash = generate_password_hash(password)
        cur = db.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
            (username, pw_hash, now_str()),
        )
        db.commit()
        log_action("register", username, user_id=cur.lastrowid)
        flash("Account created. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):
            flash("Invalid username or password.", "danger")
            return render_template("login.html")

        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        log_action("login", username)
        flash("Logged in successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    log_action("logout", session.get("username", ""))
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    user_id = session["user_id"]
    db = get_db()

    # Fetch only records owned by the logged-in user
    files = db.execute(
        "SELECT * FROM monitored_files WHERE user_id = ? ORDER BY id DESC",
        (user_id,),
    ).fetchall()

    urls = db.execute(
        "SELECT * FROM monitored_urls WHERE user_id = ? ORDER BY id DESC",
        (user_id,),
    ).fetchall()

    safe_count = sum(1 for f in files if f["status"] == "Safe")
    modified_count = sum(1 for f in files if f["status"] == "Modified")
    deleted_count = sum(1 for f in files if f["status"] == "Deleted")

    return render_template(
        "dashboard.html",
        files=files,
        urls=urls,
        safe_count=safe_count,
        modified_count=modified_count,
        deleted_count=deleted_count,
        realtime_available=WATCHDOG_AVAILABLE,
        email_configured=bool(SMTP_HOST),
    )


@app.route("/browse")
@login_required
def browse():
    # JSON file browser used by the "Browse" modal on the dashboard
    raw_path = request.args.get("path", "").strip()
    shortcut = request.args.get("shortcut", "").strip()

    if shortcut:
        # e.g. ?shortcut=desktop opens the user's Desktop straight away
        resolved = shortcut_paths().get(shortcut.lower())
        if resolved and os.path.isdir(resolved):
            raw_path = resolved
        else:
            return jsonify(drives_payload())

    if not raw_path:
        return jsonify(drives_payload())

    target = clean_file_path(raw_path)
    if not os.path.isdir(target):
        return jsonify({"error": "Folder not found."}), 404

    try:
        entries = list_directory(target)
    except OSError as err:
        return jsonify({"error": f"Cannot open folder: {err}"}), 403

    for entry in entries:
        entry["size_label"] = file_size_label(entry["size"])

    parent = os.path.dirname(os.path.normpath(target))
    if parent == target:  # already at a drive root
        parent = ""

    return jsonify(
        {
            "path": target,
            "parent": parent,
            "shortcuts": shortcut_entries(),
            "entries": entries,
        }
    )


@app.route("/add-url", methods=["POST"])
@login_required
def add_url():
    raw_url = request.form.get("url", "")
    url = normalize_url(raw_url)
    kind = request.form.get("kind", "page")
    if kind not in URL_KINDS:
        kind = "page"

    if not url:
        flash("Enter a valid URL.", "danger")
        return redirect(url_for("dashboard"))

    try:
        if kind == "media":
            baseline_hash, meta = media_signature(url)
        else:
            baseline_hash, meta = compute_url_hash(url), None
    except (urllib.error.URLError, ValueError, OSError) as err:
        flash(f"Could not reach the URL: {err}", "danger")
        return redirect(url_for("dashboard"))

    user_id = session["user_id"]
    timestamp = now_str()
    db = get_db()

    try:
        db.execute(
            """
            INSERT INTO monitored_urls
                (user_id, url, kind, baseline_hash, meta, status, last_checked, created_at)
            VALUES (?, ?, ?, ?, ?, 'Safe', ?, ?)
            """,
            (
                user_id,
                url,
                kind,
                baseline_hash,
                json.dumps(meta) if meta else None,
                timestamp,
                timestamp,
            ),
        )
        db.commit()
        label = "video/direct link" if kind == "media" else "web page"
        log_action("add_url", f"{label}: {url}")
        flash(f"Now monitoring {label}: {url}", "success")
    except sqlite3.IntegrityError:
        flash("This URL is already being monitored.", "warning")

    return redirect(url_for("dashboard"))


@app.route("/remove-url/<int:url_id>", methods=["POST"])
@login_required
def remove_url(url_id):
    user_id = session["user_id"]
    db = get_db()

    record = db.execute(
        "SELECT url FROM monitored_urls WHERE id = ? AND user_id = ?",
        (url_id, user_id),
    ).fetchone()

    cur = db.execute(
        "DELETE FROM monitored_urls WHERE id = ? AND user_id = ?",
        (url_id, user_id),
    )
    db.commit()

    if cur.rowcount == 0:
        flash("URL not found.", "warning")
    else:
        log_action("remove_url", record["url"])
        flash("URL removed from monitoring.", "info")

    return redirect(url_for("dashboard"))


@app.route("/update-url-baseline/<int:url_id>", methods=["POST"])
@login_required
def update_url_baseline(url_id):
    user_id = session["user_id"]
    db = get_db()

    record = db.execute(
        "SELECT * FROM monitored_urls WHERE id = ? AND user_id = ?",
        (url_id, user_id),
    ).fetchone()

    if record is None:
        flash("URL not found.", "warning")
        return redirect(url_for("dashboard"))

    try:
        if (record["kind"] or "page") == "media":
            new_hash, meta = media_signature(record["url"])
        else:
            new_hash, meta = compute_url_hash(record["url"]), None
    except (urllib.error.URLError, ValueError, OSError) as err:
        flash(f"Unable to read URL: {err}", "danger")
        return redirect(url_for("dashboard"))

    db.execute(
        """
        UPDATE monitored_urls
        SET baseline_hash = ?, meta = ?, status = 'Safe', last_checked = ?
        WHERE id = ? AND user_id = ?
        """,
        (new_hash, json.dumps(meta) if meta else None, now_str(), url_id, user_id),
    )
    db.commit()
    log_action("update_url_baseline", record["url"])
    flash("URL baseline updated to the current state.", "success")
    return redirect(url_for("dashboard"))


@app.route("/add-file", methods=["POST"])
@login_required
def add_file():
    # Accept one or many paths (the Browse modal can select several files at once)
    raw_paths = [p for p in request.form.getlist("file_path") if p.strip()]

    if not raw_paths:
        flash("Select a file or folder to monitor.", "danger")
        return redirect(url_for("dashboard"))

    # Expand every selected path (single file or folder) into concrete files
    files_to_add = []
    for raw_path in raw_paths:
        target_path = clean_file_path(raw_path)
        if not os.path.exists(target_path):
            continue

        if os.path.isfile(target_path):
            files_to_add.append(target_path)
        elif os.path.isdir(target_path):
            for root, _, filenames in os.walk(target_path):
                for name in filenames:
                    full_file_path = os.path.normpath(os.path.join(root, name))
                    if os.path.isfile(full_file_path):
                        files_to_add.append(full_file_path)

    # Remove duplicates while keeping order
    files_to_add = list(dict.fromkeys(files_to_add))

    if not files_to_add:
        flash("No files found at the selected path(s).", "warning")
        return redirect(url_for("dashboard"))

    user_id = session["user_id"]
    timestamp = now_str()
    db = get_db()

    added_count = 0
    skipped_count = 0
    error_count = 0

    for file_path in files_to_add:
        try:
            baseline_hash = compute_sha256(file_path)
        except OSError:
            error_count += 1
            continue

        try:
            db.execute(
                """
                INSERT INTO monitored_files
                    (user_id, file_path, baseline_hash, status, last_checked, created_at)
                VALUES (?, ?, ?, 'Safe', ?, ?)
                """,
                (user_id, file_path, baseline_hash, timestamp, timestamp),
            )
            added_count += 1
        except sqlite3.IntegrityError:
            skipped_count += 1

    db.commit()
    log_action(
        "add_file",
        f"{added_count} added, {skipped_count} already monitored, {error_count} unreadable",
    )

    if added_count > 0:
        flash(
            f"Added {added_count} file(s) with baseline SHA-256 hash. "
            f"(Already monitored: {skipped_count}, Unreadable: {error_count})",
            "success",
        )
    else:
        flash(
            f"No new files added. (Already monitored: {skipped_count}, Unreadable: {error_count})",
            "warning",
        )

    return redirect(url_for("dashboard"))


@app.route("/remove-file/<int:file_id>", methods=["POST"])
@login_required
def remove_file(file_id):
    user_id = session["user_id"]
    db = get_db()

    record = db.execute(
        "SELECT file_path FROM monitored_files WHERE id = ? AND user_id = ?",
        (file_id, user_id),
    ).fetchone()

    cur = db.execute(
        "DELETE FROM monitored_files WHERE id = ? AND user_id = ?",
        (file_id, user_id),
    )
    db.commit()

    if cur.rowcount == 0:
        flash("File not found.", "warning")
    else:
        log_action("remove_file", record["file_path"])
        flash("File removed from monitoring.", "info")

    return redirect(url_for("dashboard"))


@app.route("/remove-all-files", methods=["POST"])
@login_required
def remove_all_files():
    """Remove every monitored file for the user, together with its old history."""
    user_id = session["user_id"]
    db = get_db()

    paths = [
        row["file_path"]
        for row in db.execute(
            "SELECT file_path FROM monitored_files WHERE user_id = ?", (user_id,)
        ).fetchall()
    ]

    if not paths:
        flash("No files to remove.", "warning")
        return redirect(url_for("dashboard"))

    # Clear the alerts and scan history that belong to these files as well,
    # so no old data is left behind (URL rows store a link, never a file path).
    placeholders = ",".join("?" for _ in paths)
    db.execute(
        f"DELETE FROM alerts WHERE user_id = ? AND file_path IN ({placeholders})",
        [user_id, *paths],
    )
    db.execute(
        f"DELETE FROM scan_history WHERE user_id = ? AND file_path IN ({placeholders})",
        [user_id, *paths],
    )
    db.execute("DELETE FROM monitored_files WHERE user_id = ?", (user_id,))
    db.commit()

    log_action("remove_all_files", f"{len(paths)} file(s) and their history")
    flash(f"Removed {len(paths)} file(s) and all their history.", "info")
    return redirect(url_for("dashboard"))


@app.route("/update-baseline/<int:file_id>", methods=["POST"])
@login_required
def update_baseline(file_id):
    user_id = session["user_id"]
    db = get_db()

    record = db.execute(
        "SELECT * FROM monitored_files WHERE id = ? AND user_id = ?",
        (file_id, user_id),
    ).fetchone()

    if record is None:
        flash("File not found.", "warning")
        return redirect(url_for("dashboard"))

    file_path = record["file_path"]
    if not os.path.isfile(file_path):
        flash("Cannot update baseline because the file is missing.", "danger")
        return redirect(url_for("dashboard"))

    try:
        new_hash = compute_sha256(file_path)
    except OSError as err:
        flash(f"Unable to read file: {err}", "danger")
        return redirect(url_for("dashboard"))

    timestamp = now_str()
    db.execute(
        """
        UPDATE monitored_files
        SET baseline_hash = ?, status = 'Safe', last_checked = ?
        WHERE id = ? AND user_id = ?
        """,
        (new_hash, timestamp, file_id, user_id),
    )
    db.commit()
    log_action("update_baseline", file_path)
    flash("Baseline updated to current file hash.", "success")
    return redirect(url_for("dashboard"))


@app.route("/scan", methods=["POST"])
@login_required
def scan_now():
    user_id = session["user_id"]
    db = get_db()

    files = db.execute(
        "SELECT * FROM monitored_files WHERE user_id = ? ORDER BY id ASC",
        (user_id,),
    ).fetchall()

    if not files:
        flash("No monitored files to scan.", "info")
        return redirect(url_for("dashboard"))

    scan_time = now_str()
    alert_count = 0

    for f in files:
        file_id = f["id"]
        file_path = f["file_path"]
        old_hash = f["baseline_hash"]

        if not os.path.isfile(file_path):
            result = "Deleted"
            new_hash = None
            db.execute(
                "UPDATE monitored_files SET status = ?, last_checked = ? WHERE id = ? AND user_id = ?",
                (result, scan_time, file_id, user_id),
            )
            db.execute(
                """
                INSERT INTO alerts
                    (user_id, monitored_file_id, file_path, alert_type, message, created_at)
                VALUES (?, ?, ?, 'Deleted', ?, ?)
                """,
                (user_id, file_id, file_path, f"File missing during scan: {file_path}", scan_time),
            )
            alert_count += 1
        else:
            try:
                current_hash = compute_sha256(file_path)
            except OSError:
                current_hash = None

            if current_hash is None:
                result = "Deleted"
                new_hash = None
                db.execute(
                    "UPDATE monitored_files SET status = ?, last_checked = ? WHERE id = ? AND user_id = ?",
                    (result, scan_time, file_id, user_id),
                )
                db.execute(
                    """
                    INSERT INTO alerts
                        (user_id, monitored_file_id, file_path, alert_type, message, created_at)
                    VALUES (?, ?, ?, 'Deleted', ?, ?)
                    """,
                    (user_id, file_id, file_path, f"File could not be read: {file_path}", scan_time),
                )
                alert_count += 1
            elif current_hash != old_hash:
                result = "Modified"
                new_hash = current_hash
                db.execute(
                    "UPDATE monitored_files SET status = ?, last_checked = ? WHERE id = ? AND user_id = ?",
                    (result, scan_time, file_id, user_id),
                )
                db.execute(
                    """
                    INSERT INTO alerts
                        (user_id, monitored_file_id, file_path, alert_type, message, created_at)
                    VALUES (?, ?, ?, 'Modified', ?, ?)
                    """,
                    (
                        user_id,
                        file_id,
                        file_path,
                        f"Hash changed from {old_hash[:12]}... to {current_hash[:12]}...",
                        scan_time,
                    ),
                )
                alert_count += 1
            else:
                result = "Safe"
                new_hash = current_hash
                db.execute(
                    "UPDATE monitored_files SET status = ?, last_checked = ? WHERE id = ? AND user_id = ?",
                    (result, scan_time, file_id, user_id),
                )

        # Record scan result in scan_history
        db.execute(
            """
            INSERT INTO scan_history
                (user_id, monitored_file_id, file_path, result, old_hash, new_hash, scanned_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, file_id, file_path, result, old_hash, new_hash, scan_time),
        )

    # Scan monitored URLs: web pages by content hash, video/direct links by headers
    url_rows = db.execute(
        "SELECT * FROM monitored_urls WHERE user_id = ? ORDER BY id ASC",
        (user_id,),
    ).fetchall()

    for u in url_rows:
        url_id = u["id"]
        url = u["url"]
        old_hash = u["baseline_hash"]

        result, new_hash, meta, message = evaluate_url(url, u["kind"] or "page", old_hash)

        db.execute(
            """
            UPDATE monitored_urls
            SET status = ?, meta = ?, last_checked = ?
            WHERE id = ? AND user_id = ?
            """,
            (
                result,
                json.dumps(meta) if meta else u["meta"],
                scan_time,
                url_id,
                user_id,
            ),
        )

        if message:
            db.execute(
                """
                INSERT INTO alerts
                    (user_id, monitored_file_id, file_path, alert_type, message, created_at)
                VALUES (?, NULL, ?, ?, ?, ?)
                """,
                (user_id, url, result, message, scan_time),
            )
            alert_count += 1

        db.execute(
            """
            INSERT INTO scan_history
                (user_id, monitored_file_id, file_path, result, old_hash, new_hash, scanned_at)
            VALUES (?, NULL, ?, ?, ?, ?, ?)
            """,
            (user_id, url, result, old_hash, new_hash, scan_time),
        )

    db.commit()

    # Mail one summary when the scan found issues and the user enabled notifications
    if alert_count:
        raised = db.execute(
            """
            SELECT file_path, alert_type, message FROM alerts
            WHERE user_id = ? AND created_at = ? ORDER BY id ASC
            """,
            (user_id, scan_time),
        ).fetchall()
        body = "\n".join(
            f"[{row['alert_type']}] {row['file_path']}\n    {row['message']}"
            for row in raised
        )
        notify_user(db, user_id, f"[FIMS] Scan found {alert_count} issue(s)", body)

    log_action(
        "scan",
        f"{len(files)} file(s) and {len(url_rows)} URL(s) checked, {alert_count} alert(s)",
    )
    flash(
        f"Scan finished ({len(files)} file(s) and {len(url_rows)} URL(s) checked, "
        f"{alert_count} alert(s)).",
        "info",
    )
    return redirect(url_for("dashboard"))


ALERT_TYPES = ("Modified", "Deleted", "Unreachable")
LIST_LIMIT = 200


@app.route("/alerts")
@login_required
def alerts():
    user_id = session["user_id"]
    db = get_db()

    # view=latest shows only the newest alert per target (default), view=all shows everything
    view = request.args.get("view", "latest")
    if view not in ("latest", "all"):
        view = "latest"

    alert_type = request.args.get("type", "all")
    if alert_type not in ALERT_TYPES:
        alert_type = "all"

    type_sql = "alert_type IN (%s)" % ", ".join("?" for _ in ALERT_TYPES)
    params = [user_id, *ALERT_TYPES]

    if alert_type != "all":
        type_sql = "alert_type = ?"
        params = [user_id, alert_type]

    if view == "latest":
        rows = db.execute(
            f"""
            SELECT * FROM alerts a
            WHERE a.user_id = ? AND a.{type_sql}
              AND a.id = (
                  SELECT MAX(b.id) FROM alerts b
                  WHERE b.user_id = a.user_id AND b.file_path = a.file_path
                    AND b.{type_sql}
              )
            ORDER BY a.id DESC LIMIT {LIST_LIMIT}
            """,
            params + params[1:],
        ).fetchall()
    else:
        rows = db.execute(
            f"""
            SELECT * FROM alerts
            WHERE user_id = ? AND {type_sql}
            ORDER BY id DESC LIMIT {LIST_LIMIT}
            """,
            params,
        ).fetchall()

    counts = db.execute(
        """
        SELECT alert_type, COUNT(*) AS total FROM alerts
        WHERE user_id = ? GROUP BY alert_type
        """,
        (user_id,),
    ).fetchall()
    count_map = {c["alert_type"]: c["total"] for c in counts}

    return render_template(
        "alerts.html",
        alerts=rows,
        view=view,
        active_type=alert_type,
        count_map=count_map,
    )


@app.route("/history")
@login_required
def history():
    user_id = session["user_id"]
    db = get_db()

    # view=latest keeps only the most recent scan per target (default)
    view = request.args.get("view", "latest")
    if view not in ("latest", "all"):
        view = "latest"

    result = request.args.get("result", "all")
    if result not in ("Safe", "Modified", "Deleted", "Unreachable"):
        result = "all"

    if result != "all":
        result_sql = "result = ?"
        params = [user_id, result]
    else:
        result_sql = "1 = 1"
        params = [user_id]

    if view == "latest":
        rows = db.execute(
            f"""
            SELECT * FROM scan_history h
            WHERE h.user_id = ? AND {result_sql}
              AND h.id = (
                  SELECT MAX(x.id) FROM scan_history x
                  WHERE x.user_id = h.user_id AND x.file_path = h.file_path
              )
            ORDER BY h.id DESC LIMIT {LIST_LIMIT}
            """,
            params,
        ).fetchall()
    else:
        rows = db.execute(
            f"""
            SELECT * FROM scan_history
            WHERE user_id = ? AND {result_sql}
            ORDER BY id DESC LIMIT {LIST_LIMIT}
            """,
            params,
        ).fetchall()

    return render_template(
        "history.html",
        history_rows=rows,
        view=view,
        active_result=result,
    )


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    user_id = session["user_id"]
    db = get_db()

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        notify_enabled = 1 if request.form.get("notify_enabled") else 0

        if notify_enabled and not email:
            flash("Enter an email address before enabling email alerts.", "danger")
            return redirect(url_for("settings"))

        db.execute(
            "UPDATE users SET email = ?, notify_enabled = ? WHERE id = ?",
            (email or None, notify_enabled, user_id),
        )
        db.commit()
        log_action(
            "settings",
            f"email={email or '-'} notify={'on' if notify_enabled else 'off'}",
        )
        flash("Alert settings saved.", "success")
        return redirect(url_for("settings"))

    user = db.execute(
        "SELECT username, email, notify_enabled FROM users WHERE id = ?", (user_id,)
    ).fetchone()

    return render_template(
        "settings.html",
        user=user,
        smtp_configured=bool(SMTP_HOST),
        smtp_host=SMTP_HOST,
        smtp_from=SMTP_FROM,
        realtime_available=WATCHDOG_AVAILABLE,
    )


@app.route("/audit")
@login_required
def audit():
    user_id = session["user_id"]
    db = get_db()

    action = request.args.get("action", "all")
    if action not in AUDIT_ACTIONS:
        action = "all"

    if action == "all":
        rows = db.execute(
            "SELECT * FROM audit_logs WHERE user_id = ? ORDER BY id DESC LIMIT ?",
            (user_id, LIST_LIMIT),
        ).fetchall()
    else:
        rows = db.execute(
            """
            SELECT * FROM audit_logs
            WHERE user_id = ? AND action = ?
            ORDER BY id DESC LIMIT ?
            """,
            (user_id, action, LIST_LIMIT),
        ).fetchall()

    return render_template(
        "audit.html",
        logs=rows,
        actions=AUDIT_ACTIONS,
        active_action=action,
    )


@app.route("/audit/export.csv")
@login_required
def export_audit():
    user_id = session["user_id"]
    db = get_db()

    rows = [
        (row["created_at"], row["action"], row["detail"], row["ip_address"])
        for row in db.execute(
            """
            SELECT created_at, action, detail, ip_address FROM audit_logs
            WHERE user_id = ? ORDER BY id DESC
            """,
            (user_id,),
        )
    ]
    return csv_response(
        "fims_audit_log.csv", ("Timestamp", "Action", "Detail", "IP Address"), rows
    )


@app.route("/export/integrity.csv")
@login_required
def export_integrity():
    # One report with every monitored file and URL plus its current status
    user_id = session["user_id"]
    db = get_db()

    rows = []
    for record in db.execute(
        "SELECT * FROM monitored_files WHERE user_id = ? ORDER BY id", (user_id,)
    ):
        rows.append(
            (
                record["file_path"],
                "file",
                record["status"],
                record["baseline_hash"],
                record["last_checked"] or "Never",
            )
        )
    for record in db.execute(
        "SELECT * FROM monitored_urls WHERE user_id = ? ORDER BY id", (user_id,)
    ):
        rows.append(
            (
                record["url"],
                record["kind"] or "page",
                record["status"],
                record["baseline_hash"],
                record["last_checked"] or "Never",
            )
        )

    return csv_response(
        "fims_integrity_report.csv",
        ("Target", "Type", "Status", "Baseline", "Last Checked"),
        rows,
    )


class RealtimeMonitor:
    # Watches folders that hold monitored files and alerts the moment they change

    def __init__(self, db_path, interval=5, debounce=1.0):
        self.db_path = db_path
        self.interval = interval
        self.debounce = debounce
        self._observer = None
        self._watches = {}
        self._pending = set()
        self._seen = {}
        self._lock = threading.Lock()

    def start(self):
        if not WATCHDOG_AVAILABLE:
            app.logger.warning("watchdog is not installed - real-time monitoring is off")
            return False
        self._observer = Observer()
        self._observer.daemon = True
        self._observer.start()
        threading.Thread(target=self._sync_loop, daemon=True).start()
        threading.Thread(target=self._process_loop, daemon=True).start()
        app.logger.info("Real-time monitoring started")
        return True

    def _connect(self):
        # The watcher runs outside a request, so it opens its own connections
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _sync_loop(self):
        while True:
            try:
                self.sync()
            except Exception as err:  # keep the watcher alive on transient errors
                app.logger.warning("Watcher sync failed: %s", err)
            time.sleep(self.interval)

    def sync(self):
        # Watch the parent folder of every monitored file (one level, not recursive)
        conn = self._connect()
        try:
            paths = [
                row["file_path"]
                for row in conn.execute("SELECT file_path FROM monitored_files")
            ]
        finally:
            conn.close()

        wanted = {os.path.dirname(p) for p in paths if p}
        wanted = {folder for folder in wanted if os.path.isdir(folder)}

        for folder in wanted - set(self._watches):
            self._watches[folder] = self._observer.schedule(
                self._build_handler(), folder, recursive=False
            )
        for folder in set(self._watches) - wanted:
            self._observer.unschedule(self._watches.pop(folder))

    def _build_handler(self):
        monitor = self

        class _Handler(FileSystemEventHandler):
            def on_modified(self, event):
                if not event.is_directory:
                    monitor.queue(event.src_path)

            def on_created(self, event):
                if not event.is_directory:
                    monitor.queue(event.src_path)

            def on_deleted(self, event):
                if not event.is_directory:
                    monitor.queue(event.src_path)

            def on_moved(self, event):
                if not event.is_directory:
                    monitor.queue(event.src_path)
                    monitor.queue(event.dest_path)

        return _Handler()

    def queue(self, path):
        # Collect the path; the worker debounces bursts of events on the same file
        with self._lock:
            self._pending.add(os.path.normpath(path))

    def _process_loop(self):
        while True:
            time.sleep(self.debounce)
            with self._lock:
                pending, self._pending = self._pending, set()
            for path in pending:
                try:
                    self.check(path)
                except Exception as err:  # keep the watcher alive on transient errors
                    app.logger.warning("Real-time check failed for %s: %s", path, err)

    def check(self, path):
        # Re-hash the file and alert only when it really differs from the baseline
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM monitored_files WHERE file_path = ?", (path,)
            ).fetchall()
            if not rows:
                return

            exists = os.path.isfile(path)
            current_hash = None
            if exists:
                try:
                    current_hash = compute_sha256(path)
                except OSError:
                    exists = False

            marker = current_hash if exists else None
            with self._lock:
                if path in self._seen and self._seen[path] == marker:
                    return
                self._seen[path] = marker

            timestamp = now_str()
            for row in rows:
                old_hash = row["baseline_hash"]
                if exists and current_hash == old_hash:
                    conn.execute(
                        "UPDATE monitored_files SET status = 'Safe', last_checked = ? WHERE id = ?",
                        (timestamp, row["id"]),
                    )
                    continue

                result = "Modified" if exists else "Deleted"
                message = (
                    f"Real-time: hash changed from {old_hash[:12]}... to {current_hash[:12]}..."
                    if exists
                    else f"Real-time: file deleted or moved away: {path}"
                )
                conn.execute(
                    "UPDATE monitored_files SET status = ?, last_checked = ? WHERE id = ?",
                    (result, timestamp, row["id"]),
                )
                conn.execute(
                    """
                    INSERT INTO alerts
                        (user_id, monitored_file_id, file_path, alert_type, message, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (row["user_id"], row["id"], path, result, message, timestamp),
                )
                conn.execute(
                    """
                    INSERT INTO scan_history
                        (user_id, monitored_file_id, file_path, result, old_hash, new_hash, scanned_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (row["user_id"], row["id"], path, result, old_hash, current_hash, timestamp),
                )
                notify_user(
                    conn,
                    row["user_id"],
                    f"[FIMS] {result}: {os.path.basename(path)}",
                    message,
                )
            conn.commit()
        finally:
            conn.close()


realtime_monitor = RealtimeMonitor(DB_PATH)


if __name__ == "__main__":
    init_db()
    # The debug reloader starts the app twice; only the reloaded child should watch files
    if os.environ.get("WERKZEUG_RUN_MAIN") == "true":
        realtime_monitor.start()
    app.run(debug=True)