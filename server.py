import base64
import gzip
import hashlib
import hmac
import json
import mimetypes
import os
import queue
import re
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("DB_PATH", str(BASE_DIR / "startauth.db")))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR = Path(os.environ.get("UPLOADS_DIR", str(DB_PATH.parent / "uploads")))
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
PORT = int(os.environ.get("PORT", "8765"))
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]

if DATABASE_URL:
    import psycopg
    from psycopg.rows import dict_row

PG_POOL: queue.Queue = queue.Queue(maxsize=8)

DEFAULT_ADMIN_USER = os.environ.get("STARTAUTH_ADMIN_USER", "admin")
DEFAULT_ADMIN_PASS = os.environ.get("STARTAUTH_ADMIN_PASS", "startauth123")

# Admin sessions: token -> {"username": str, "role": str, "expires_at": datetime}
SESSIONS: dict[str, dict] = {}
# Client /api/1.2 sessions: sessionid -> {"app_id": str, "enckey": str, "secret": str}
CLIENT_SESSIONS: dict[str, dict] = {}
# Brute-force protection: ip -> {"count": int, "locked_until": datetime | None}
LOGIN_ATTEMPTS: dict[str, dict] = {}
# Global API rate limiter: ip -> {"window_start": datetime, "count": int}
RATE_LIMITS: dict[str, dict] = {}
BANNED_IPS_CACHE: set[str] = set()
STATIC_CACHE: dict[str, tuple[float, bytes, bytes]] = {}
DB_WRITE_LOCK = threading.RLock()


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def log_security_event(ip: str, event: str, detail: str = "", conn: sqlite3.Connection | None = None) -> None:
    try:
        if conn is not None:
            conn.execute(
                "INSERT INTO security_logs (ip, event, detail, created_at) VALUES (?, ?, ?, ?)",
                (ip[:64], event[:64], detail[:300], iso_now()),
            )
            return
        with DB_WRITE_LOCK:
            with get_db() as c:
                c.execute(
                    "INSERT INTO security_logs (ip, event, detail, created_at) VALUES (?, ?, ?, ?)",
                    (ip[:64], event[:64], detail[:300], iso_now()),
                )
    except Exception:
        pass


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat()


def hash_password(password: str, salt: str | None = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, expected = stored.split("$", 1)
    except ValueError:
        return False
    candidate = hash_password(password, salt).split("$", 1)[1]
    return hmac.compare_digest(candidate, expected)


_PG_CONFLICT_MAP = {
    "admin_sessions": ("token_hash", ["username", "role", "ip", "expires_at"]),
    "ip_blacklist": ("ip", ["reason", "created_at"]),
    "global_vars": ("app_id, var_name", ["var_value", "updated_at"]),
    "apps": ("app_id", ["name", "owner_id", "app_secret", "version", "security_mode", "status"]),
    "licenses": ("license_key", ["app_id", "note", "duration_days", "status", "hwid", "last_ip", "expires_at"]),
}


def _translate_sql_pg(sql: str) -> str:
    s = sql.strip().replace("?", "%s")
    m = re.match(r"^INSERT\s+OR\s+REPLACE\s+INTO\s+(\w+)\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)", s, flags=re.IGNORECASE)
    if m:
        tbl = m.group(1).lower()
        cols = m.group(2)
        vals = m.group(3)
        if tbl in _PG_CONFLICT_MAP:
            conflict_target, upd_cols = _PG_CONFLICT_MAP[tbl]
            upd_sql = ", ".join(f"{c}=excluded.{c}" for c in upd_cols)
            return f"INSERT INTO {tbl} ({cols}) VALUES ({vals}) ON CONFLICT ({conflict_target}) DO UPDATE SET {upd_sql}"
    return s


class _PgConn:
    def __init__(self, conn) -> None:
        self._conn = conn

    def execute(self, sql: str, params=()):
        return self._conn.execute(_translate_sql_pg(sql), tuple(params))

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        keep = False
        try:
            if exc_type is None:
                self._conn.commit()
                keep = not self._conn.closed
            else:
                self._conn.rollback()
        except Exception:
            keep = False
        if keep:
            try:
                PG_POOL.put_nowait(self._conn)
                return
            except queue.Full:
                pass
        try:
            self._conn.close()
        except Exception:
            pass


def get_db():
    if DATABASE_URL:
        while True:
            try:
                conn = PG_POOL.get_nowait()
                if not conn.closed:
                    try:
                        conn.execute("SELECT 1")
                        return _PgConn(conn)
                    except Exception:
                        try:
                            conn.close()
                        except Exception:
                            pass
            except queue.Empty:
                break
        conn = psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=10)
        return _PgConn(conn)
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    if DATABASE_URL:
        with get_db() as conn:
            stmts = [
                """CREATE TABLE IF NOT EXISTS admins (
                    id SERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'Owner',
                    created_at TEXT NOT NULL
                )""",
                """CREATE TABLE IF NOT EXISTS apps (
                    id SERIAL PRIMARY KEY,
                    name TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    app_id TEXT UNIQUE NOT NULL,
                    app_secret TEXT NOT NULL,
                    version TEXT NOT NULL DEFAULT '1.0',
                    security_mode TEXT NOT NULL DEFAULT 'compat',
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TEXT NOT NULL
                )""",
                """CREATE TABLE IF NOT EXISTS global_vars (
                    id SERIAL PRIMARY KEY,
                    app_id TEXT NOT NULL,
                    var_name TEXT NOT NULL,
                    var_value TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(app_id, var_name)
                )""",
                """CREATE TABLE IF NOT EXISTS hosted_files (
                    id SERIAL PRIMARY KEY,
                    title TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    stored_name TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    file_b64 TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                )""",
                """ALTER TABLE hosted_files ADD COLUMN IF NOT EXISTS file_b64 TEXT DEFAULT ''""",
                """CREATE TABLE IF NOT EXISTS licenses (
                    id SERIAL PRIMARY KEY,
                    app_id TEXT NOT NULL,
                    license_key TEXT UNIQUE NOT NULL,
                    note TEXT DEFAULT '',
                    duration_days INTEGER NOT NULL DEFAULT 30,
                    status TEXT NOT NULL DEFAULT 'active',
                    hwid TEXT DEFAULT NULL,
                    last_ip TEXT DEFAULT NULL,
                    expires_at TEXT DEFAULT NULL,
                    created_at TEXT NOT NULL
                )""",
                """CREATE TABLE IF NOT EXISTS admin_sessions (
                    token_hash TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    role TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )""",
                """CREATE TABLE IF NOT EXISTS ip_blacklist (
                    ip TEXT PRIMARY KEY,
                    reason TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                )""",
                """CREATE TABLE IF NOT EXISTS security_logs (
                    id SERIAL PRIMARY KEY,
                    ip TEXT NOT NULL,
                    event TEXT NOT NULL,
                    detail TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                )""",
            ]
            for st in stmts:
                conn.execute(st)
            admin_row = conn.execute("SELECT id FROM admins WHERE username = ?", (DEFAULT_ADMIN_USER,)).fetchone()
            if not admin_row:
                conn.execute(
                    "INSERT INTO admins (username, password_hash, role, created_at) VALUES (?, ?, 'Owner', ?)",
                    (DEFAULT_ADMIN_USER, hash_password(DEFAULT_ADMIN_PASS), iso_now()),
                )
            if conn.execute("SELECT COUNT(*) AS c FROM apps").fetchone()["c"] == 0:
                default_app_id = secrets.token_hex(12)
                default_owner_id = secrets.token_hex(12)
                default_secret = secrets.token_hex(32)
                conn.execute(
                    "INSERT INTO apps (name, owner_id, app_id, app_secret, version, security_mode, status, created_at) VALUES (?, ?, ?, ?, '1.0', 'compat', 'active', ?)",
                    ("2002auth", default_owner_id, default_app_id, default_secret, iso_now()),
                )
                conn.execute(
                    "INSERT INTO global_vars (app_id, var_name, var_value, updated_at) VALUES (?, ?, ?, ?)",
                    (default_app_id, "STARTAUTH_CONFIG", '{"status":"ready","version":"1.0"}', iso_now()),
                )
                sample_hwid = hashlib.sha256(b"SAMPLE-HWID-001").hexdigest()
                conn.execute(
                    "INSERT INTO licenses (app_id, license_key, note, duration_days, status, hwid, expires_at, created_at) VALUES (?, ?, ?, 30, 'active', ?, ?, ?)",
                    (default_app_id, "KEY-DEMO01", "ลูกค้า VIP", sample_hwid, (utc_now() + timedelta(days=30)).isoformat(), iso_now()),
                )
                conn.execute(
                    "INSERT INTO licenses (app_id, license_key, note, duration_days, status, hwid, expires_at, created_at) VALUES (?, ?, ?, 0, 'active', NULL, NULL, ?)",
                    (default_app_id, "KEY-LIFE99", "ถาวร", iso_now()),
                )
            BANNED_IPS_CACHE.clear()
            for row in conn.execute("SELECT ip FROM ip_blacklist").fetchall():
                BANNED_IPS_CACHE.add(row["ip"])
        return

    with get_db() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'Owner',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS apps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                app_id TEXT UNIQUE NOT NULL,
                app_secret TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT '1.0',
                security_mode TEXT NOT NULL DEFAULT 'compat',
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS global_vars (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id TEXT NOT NULL,
                var_name TEXT NOT NULL,
                var_value TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(app_id, var_name)
            );

            CREATE TABLE IF NOT EXISTS hosted_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                filename TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                file_b64 TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS licenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id TEXT NOT NULL,
                license_key TEXT UNIQUE NOT NULL,
                note TEXT DEFAULT '',
                duration_days INTEGER NOT NULL DEFAULT 30,
                status TEXT NOT NULL DEFAULT 'active',
                hwid TEXT DEFAULT NULL,
                last_ip TEXT DEFAULT NULL,
                expires_at TEXT DEFAULT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS admin_sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                ip TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ip_blacklist (
                ip TEXT PRIMARY KEY,
                reason TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                event TEXT NOT NULL,
                detail TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )

        # Ensure schema compatibility if upgrading from previous startauth.db
        admin_cols = {r["name"] for r in conn.execute("PRAGMA table_info(admins)").fetchall()}
        if "role" not in admin_cols:
            conn.execute("ALTER TABLE admins ADD COLUMN role TEXT NOT NULL DEFAULT 'Owner'")
        file_cols = {r["name"] for r in conn.execute("PRAGMA table_info(hosted_files)").fetchall()}
        if "file_b64" not in file_cols:
            conn.execute("ALTER TABLE hosted_files ADD COLUMN file_b64 TEXT DEFAULT ''")
        app_cols = {r["name"] for r in conn.execute("PRAGMA table_info(apps)").fetchall()}
        if "owner_id" not in app_cols:
            conn.executescript(
                """
                DROP TABLE IF EXISTS apps;
                DROP TABLE IF EXISTS licenses;
                CREATE TABLE apps (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    app_id TEXT UNIQUE NOT NULL,
                    app_secret TEXT NOT NULL,
                    version TEXT NOT NULL DEFAULT '1.0',
                    security_mode TEXT NOT NULL DEFAULT 'compat',
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE licenses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    app_id TEXT NOT NULL,
                    license_key TEXT UNIQUE NOT NULL,
                    note TEXT DEFAULT '',
                    duration_days INTEGER NOT NULL DEFAULT 30,
                    status TEXT NOT NULL DEFAULT 'active',
                    hwid TEXT DEFAULT NULL,
                    last_ip TEXT DEFAULT NULL,
                    expires_at TEXT DEFAULT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

        admin_row = conn.execute("SELECT id FROM admins WHERE username = ?", (DEFAULT_ADMIN_USER,)).fetchone()
        if not admin_row:
            conn.execute(
                "INSERT INTO admins (username, password_hash, role, created_at) VALUES (?, ?, 'Owner', ?)",
                (DEFAULT_ADMIN_USER, hash_password(DEFAULT_ADMIN_PASS), iso_now()),
            )

        # Seed default app if empty
        if conn.execute("SELECT COUNT(*) AS c FROM apps").fetchone()["c"] == 0:
            default_app_id = secrets.token_hex(12)
            default_owner_id = secrets.token_hex(12)
            default_secret = secrets.token_hex(32)
            conn.execute(
                """
                INSERT INTO apps (name, owner_id, app_id, app_secret, version, security_mode, status, created_at)
                VALUES (?, ?, ?, ?, '1.0', 'compat', 'active', ?)
                """,
                ("2002auth", default_owner_id, default_app_id, default_secret, iso_now()),
            )

            # Seed 1 sample Global Variable and 2 sample License Keys
            conn.execute(
                "INSERT INTO global_vars (app_id, var_name, var_value, updated_at) VALUES (?, ?, ?, ?)",
                (default_app_id, "STARTAUTH_CONFIG", '{"status":"ready","version":"1.0"}', iso_now()),
            )
            sample_hwid = hashlib.sha256(b"SAMPLE-HWID-001").hexdigest()
            conn.execute(
                """
                INSERT INTO licenses (app_id, license_key, note, duration_days, status, hwid, expires_at, created_at)
                VALUES (?, ?, ?, 30, 'active', ?, ?, ?)
                """,
                (default_app_id, "KEY-DEMO01", "ลูกค้า VIP", sample_hwid, (utc_now() + timedelta(days=30)).isoformat(), iso_now()),
            )
            conn.execute(
                """
                INSERT INTO licenses (app_id, license_key, note, duration_days, status, hwid, expires_at, created_at)
                VALUES (?, ?, ?, 0, 'active', NULL, NULL, ?)
                """,
                (default_app_id, "KEY-LIFE99", "ถาวร", iso_now()),
            )

        BANNED_IPS_CACHE.clear()
        for row in conn.execute("SELECT ip FROM ip_blacklist").fetchall():
            BANNED_IPS_CACHE.add(row["ip"])


def generate_key(prefix: str = "KEY-") -> str:
    chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    suffix = "".join(secrets.choice(chars) for _ in range(6))
    return f"{prefix}{suffix}"


class StartAuthHandler(BaseHTTPRequestHandler):
    server_version = "2002auth/1.2"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:
        pass

    def _client_ip(self) -> str:
        cf_ip = self.headers.get("CF-Connecting-IP")
        if cf_ip:
            return cf_ip.strip()
        forwarded = self.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return self.client_address[0] if self.client_address else "127.0.0.1"

    def _check_shield(self, is_api: bool = True) -> bool:
        ip = self._client_ip()
        raw_path = urlparse(self.path).path.lower()
        ua = (self.headers.get("User-Agent") or "").lower()
        scraper_sigs = ("httrack", "wget", "webcopier", "teleport", "sitesucker", "scrapy", "python-urllib", "curl/", "libwww-perl")
        if any(sig in ua for sig in scraper_sigs) and raw_path != "/api/1.2":
            log_security_event(ip, "BLOCKED_SCRAPER_DUMP", f"ua={ua[:80]} path={raw_path}")
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "Access denied"})
            return False
        blocked_prefixes = ("/.git", "/.env", "/.vscode", "/uploads", "/__pycache__")
        blocked_exact = {"/server.py", "/.gitignore", "/dockerfile", "/render.yaml", "/procfile", "/readme.md", "/startauth.db"}
        if any(raw_path.startswith(p) for p in blocked_prefixes) or raw_path in blocked_exact or raw_path.endswith(".db") or raw_path.endswith(".py"):
            log_security_event(ip, "BLOCKED_SENSITIVE_PATH", raw_path)
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "Access denied"})
            return False
        if ip in BANNED_IPS_CACHE:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "IP blocked"})
            return False
        if is_api:
            now = utc_now()
            rl = RATE_LIMITS.get(ip)
            if not rl or (now - rl["window_start"]).total_seconds() >= 60:
                RATE_LIMITS[ip] = {"window_start": now, "count": 1}
            else:
                rl["count"] += 1
                if rl["count"] > 120:
                    log_security_event(ip, "RATE_LIMIT_BLOCK", f"count={rl['count']}")
                    self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "message": "Too many requests"})
                    return False
        return True

    def _send_security_headers(self, is_html: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, private")
        if is_html:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob: https://media.giphy.com https://*.giphy.com; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
            )

    def _is_direct_asset_blocked(self) -> bool:
        fetch_dest = (self.headers.get("Sec-Fetch-Dest") or "").lower()
        fetch_mode = (self.headers.get("Sec-Fetch-Mode") or "").lower()
        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").lower()
        # Block opening /app.js or /styles.css directly in browser tab or cross-site
        if fetch_dest in ("document", "iframe") or fetch_mode == "navigate":
            return True
        if fetch_site and fetch_site not in ("same-origin", "same-site", "none"):
            return True
        return False

    def _send_json(self, status: int, payload: dict, signature: str | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        use_gzip = len(body) > 512 and "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
        if use_gzip:
            body = gzip.compress(body, compresslevel=4)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        if signature is not None:
            self.send_header("signature", signature)
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, file_path: Path, content_type: str, download_name: str | None = None) -> None:
        try:
            resolved = file_path.resolve()
            if not (resolved.is_relative_to(BASE_DIR.resolve()) or resolved.is_relative_to(UPLOADS_DIR.resolve())):
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "Forbidden"})
                return
        except Exception:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "Forbidden"})
            return
        if not resolved.exists() or not resolved.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Not found"})
            return
        key = str(resolved)
        mtime = resolved.stat().st_mtime
        if not download_name and resolved.parent == BASE_DIR.resolve():
            cached = STATIC_CACHE.get(key)
            if not cached or cached[0] != mtime:
                raw = resolved.read_bytes()
                gz = gzip.compress(raw, compresslevel=4) if len(raw) > 512 else raw
                STATIC_CACHE[key] = (mtime, raw, gz)
            _, raw, gz = STATIC_CACHE[key]
            use_gzip = len(raw) > 512 and "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
            data = gz if use_gzip else raw
        else:
            data = resolved.read_bytes()
            use_gzip = False
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        self._send_security_headers(is_html=("text/html" in content_type))
        if download_name:
            safe_dl = download_name.replace('"', "").replace("\r", "").replace("\n", "")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_dl}"')
        self.end_headers()
        self.wfile.write(data)

    def _read_body_dict(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 5_242_880:
            return {}
        raw = self.rfile.read(length)
        ctype = self.headers.get("Content-Type", "")
        if "application/x-www-form-urlencoded" in ctype:
            parsed = parse_qs(raw.decode("utf-8", errors="ignore"))
            return {k: v[0] for k, v in parsed.items()}
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def _require_admin(self) -> dict | None:
        auth_header = self.headers.get("Authorization", "")
        token = auth_header[7:].strip() if auth_header.startswith("Bearer ") else ""
        if not token:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": "กรุณาเข้าสู่ระบบ"})
            return None
        sess = SESSIONS.get(token)
        if not sess:
            th = _hash_token(token)
            with get_db() as conn:
                row = conn.execute("SELECT username, role, expires_at FROM admin_sessions WHERE token_hash = ?", (th,)).fetchone()
            if row:
                sess = {"username": row["username"], "role": row["role"], "expires_at": datetime.fromisoformat(row["expires_at"])}
                SESSIONS[token] = sess
        if not sess:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": "กรุณาเข้าสู่ระบบ"})
            return None
        if utc_now() > sess["expires_at"]:
            SESSIONS.pop(token, None)
            with get_db() as conn:
                conn.execute("DELETE FROM admin_sessions WHERE token_hash = ?", (_hash_token(token),))
            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": "เซสชันหมดอายุ"})
            return None
        return sess

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._check_shield(is_api=path.startswith("/api/")):
            return

        if path == "/robots.txt":
            txt = b"User-agent: *\nDisallow: /\n"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(txt)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(txt)
            return
        if path in ("/", "/index.html"):
            return self._send_file(BASE_DIR / "index.html", "text/html; charset=utf-8")
        if path == "/styles.css":
            if self._is_direct_asset_blocked():
                log_security_event(self._client_ip(), "BLOCKED_DIRECT_ASSET", path)
                return self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "ไม่อนุญาตให้เข้าถึงทรัพยากรนี้โดยตรง"})
            return self._send_file(BASE_DIR / "styles.css", "text/css; charset=utf-8")
        if path == "/app.js":
            if self._is_direct_asset_blocked():
                log_security_event(self._client_ip(), "BLOCKED_DIRECT_ASSET", path)
                return self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "ไม่อนุญาตให้เข้าถึงทรัพยากรนี้โดยตรง"})
            return self._send_file(BASE_DIR / "app.js", "application/javascript; charset=utf-8")
        if path == "/logo.svg":
            return self._send_file(BASE_DIR / "logo.svg", "image/svg+xml")

        # Direct hosted file download: /api/files/<id>/<filename>
        if path.startswith("/api/files/"):
            parts = path.split("/")
            if len(parts) >= 4 and parts[3].isdigit():
                fid = int(parts[3])
                with get_db() as conn:
                    row = conn.execute("SELECT * FROM hosted_files WHERE id = ?", (fid,)).fetchone()
                if row:
                    fpath = UPLOADS_DIR / row["stored_name"]
                    ctype = mimetypes.guess_type(row["filename"])[0] or "application/octet-stream"
                    if not fpath.exists() and row.get("file_b64") if isinstance(row, dict) else (row["file_b64"] if "file_b64" in row.keys() else ""):
                        b64_data = row["file_b64"]
                        if b64_data:
                            fpath.write_bytes(base64.b64decode(b64_data))
                    log_security_event(self._client_ip(), "FILE_DOWNLOAD", f"id={fid} file={row['filename']}")
                    return self._send_file(fpath, ctype, row["filename"])
            return self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "ไม่พบไฟล์"})

        if path == "/api/admin/logs":
            sess = self._require_admin()
            if not sess:
                return
            with get_db() as conn:
                logs = [dict(r) for r in conn.execute("SELECT * FROM security_logs ORDER BY id DESC LIMIT 200").fetchall()]
                bans = [dict(r) for r in conn.execute("SELECT * FROM ip_blacklist ORDER BY created_at DESC").fetchall()]
            return self._send_json(HTTPStatus.OK, {"ok": True, "logs": logs, "bans": bans})

        if path == "/api/auth/session":
            sess = self._require_admin()
            if not sess:
                return
            return self._send_json(HTTPStatus.OK, {"ok": True, "username": sess["username"], "role": sess["role"]})

        if path == "/api/admin/bootstrap":
            sess = self._require_admin()
            if not sess:
                return
            with get_db() as conn:
                conn.execute(
                    "UPDATE licenses SET status = 'expired' WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at < ?",
                    (iso_now(),),
                )
                total = conn.execute("SELECT COUNT(*) AS c FROM licenses").fetchone()["c"]
                active = conn.execute("SELECT COUNT(*) AS c FROM licenses WHERE status = 'active'").fetchone()["c"]
                used = conn.execute("SELECT COUNT(*) AS c FROM licenses WHERE hwid IS NOT NULL AND hwid != ''").fetchone()["c"]
                banned = conn.execute("SELECT COUNT(*) AS c FROM licenses WHERE status = 'banned'").fetchone()["c"]
                apps = [dict(r) for r in conn.execute("SELECT * FROM apps ORDER BY id ASC").fetchall()]
                variables = [dict(r) for r in conn.execute("SELECT v.*, a.name AS app_name FROM global_vars v LEFT JOIN apps a ON v.app_id = a.app_id ORDER BY v.id DESC").fetchall()]
                files = [dict(r) for r in conn.execute("SELECT id, title, filename, stored_name, size_bytes, created_at FROM hosted_files ORDER BY id DESC").fetchall()]
                licenses = [dict(r) for r in conn.execute("SELECT l.*, a.name AS app_name FROM licenses l LEFT JOIN apps a ON l.app_id = a.app_id ORDER BY l.id DESC LIMIT 500").fetchall()]
                logs = [dict(r) for r in conn.execute("SELECT * FROM security_logs ORDER BY id DESC LIMIT 150").fetchall()]
                bans = [dict(r) for r in conn.execute("SELECT * FROM ip_blacklist ORDER BY created_at DESC").fetchall()]
            return self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "db_mode": "postgres" if DATABASE_URL else "sqlite",
                    "username": sess["username"],
                    "role": sess["role"],
                    "stats": {"total": total, "active": active, "used": used, "banned": banned},
                    "apps": apps,
                    "variables": variables,
                    "files": files,
                    "licenses": licenses,
                    "logs": logs,
                    "bans": bans,
                },
            )

        if path == "/api/admin/backup":
            sess = self._require_admin()
            if not sess:
                return
            with get_db() as conn:
                out = {
                    "apps": [dict(r) for r in conn.execute("SELECT * FROM apps ORDER BY id ASC").fetchall()],
                    "global_vars": [dict(r) for r in conn.execute("SELECT * FROM global_vars ORDER BY id ASC").fetchall()],
                    "licenses": [dict(r) for r in conn.execute("SELECT * FROM licenses ORDER BY id ASC").fetchall()],
                    "ip_blacklist": [dict(r) for r in conn.execute("SELECT * FROM ip_blacklist ORDER BY created_at ASC").fetchall()],
                }
            return self._send_json(HTTPStatus.OK, out)

        if path == "/api/admin/overview":
            sess = self._require_admin()
            if not sess:
                return
            with get_db() as conn:
                conn.execute(
                    "UPDATE licenses SET status = 'expired' WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at < ?",
                    (iso_now(),),
                )
                total = conn.execute("SELECT COUNT(*) AS c FROM licenses").fetchone()["c"]
                active = conn.execute("SELECT COUNT(*) AS c FROM licenses WHERE status = 'active'").fetchone()["c"]
                used = conn.execute("SELECT COUNT(*) AS c FROM licenses WHERE hwid IS NOT NULL AND hwid != ''").fetchone()["c"]
                banned = conn.execute("SELECT COUNT(*) AS c FROM licenses WHERE status = 'banned'").fetchone()["c"]
                apps = [dict(r) for r in conn.execute("SELECT * FROM apps ORDER BY id ASC").fetchall()]
            return self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "db_mode": "postgres" if DATABASE_URL else "sqlite",
                    "username": sess["username"],
                    "role": sess["role"],
                    "stats": {"total": total, "active": active, "used": used, "banned": banned},
                    "apps": apps,
                },
            )

        if path == "/api/admin/apps":
            if not self._require_admin():
                return
            with get_db() as conn:
                apps = [dict(r) for r in conn.execute("SELECT * FROM apps ORDER BY id ASC").fetchall()]
            return self._send_json(HTTPStatus.OK, {"ok": True, "apps": apps})

        if path == "/api/admin/variables":
            if not self._require_admin():
                return
            q = (parse_qs(parsed.query).get("q", [""])[0]).strip()
            with get_db() as conn:
                sql = """
                    SELECT v.*, a.name AS app_name
                    FROM global_vars v
                    LEFT JOIN apps a ON v.app_id = a.app_id
                    WHERE 1=1
                """
                params: list = []
                if q:
                    sql += " AND (v.var_name LIKE ? OR a.name LIKE ? OR v.var_value LIKE ?)"
                    like = f"%{q}%"
                    params.extend([like, like, like])
                sql += " ORDER BY v.id DESC"
                rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
            return self._send_json(HTTPStatus.OK, {"ok": True, "variables": rows})

        if path == "/api/admin/files":
            if not self._require_admin():
                return
            with get_db() as conn:
                rows = [dict(r) for r in conn.execute("SELECT id, title, filename, stored_name, size_bytes, created_at FROM hosted_files ORDER BY id DESC").fetchall()]
            return self._send_json(HTTPStatus.OK, {"ok": True, "files": rows})

        if path == "/api/admin/licenses":
            if not self._require_admin():
                return
            q = (parse_qs(parsed.query).get("q", [""])[0]).strip()
            with get_db() as conn:
                conn.execute(
                    "UPDATE licenses SET status = 'expired' WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at < ?",
                    (iso_now(),),
                )
                sql = """
                    SELECT l.*, a.name AS app_name
                    FROM licenses l
                    LEFT JOIN apps a ON l.app_id = a.app_id
                    WHERE 1=1
                """
                params: list = []
                if q:
                    sql += " AND (l.license_key LIKE ? OR l.hwid LIKE ? OR l.note LIKE ? OR a.name LIKE ?)"
                    like = f"%{q}%"
                    params.extend([like, like, like, like])
                sql += " ORDER BY l.id DESC"
                rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
            return self._send_json(HTTPStatus.OK, {"ok": True, "licenses": rows})

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "ไม่พบหน้านี้"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        ip = self._client_ip()
        if not self._check_shield(is_api=True):
            return

        # Raw binary file upload for Tab 4 (ฝากโปรแกรม)
        if path == "/api/admin/files/upload":
            if not self._require_admin():
                return
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 104_857_600:  # 100 MB limit for local server
                return self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "ขนาดไฟล์ไม่ถูกต้อง"})
            title = unquote(self.headers.get("X-File-Title", "Uploaded File")).strip() or "Uploaded File"
            orig_name = unquote(self.headers.get("X-File-Name", "file.bin")).strip() or "file.bin"
            safe_name = os.path.basename(orig_name)
            stored_name = f"{secrets.token_hex(8)}_{safe_name}"
            data = self.rfile.read(length)
            (UPLOADS_DIR / stored_name).write_bytes(data)
            b64_str = base64.b64encode(data).decode("ascii") if len(data) <= 20 * 1024 * 1024 else ""
            with get_db() as conn:
                conn.execute(
                    "INSERT INTO hosted_files (title, filename, stored_name, size_bytes, file_b64, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (title, safe_name, stored_name, len(data), b64_str, iso_now()),
                )
            log_security_event(ip, "FILE_UPLOAD", f"file={safe_name} size={len(data)}")
            return self._send_json(HTTPStatus.CREATED, {"ok": True, "message": "อัปโหลดไฟล์สำเร็จ"})

        body = self._read_body_dict()

        if path == "/api/auth/login":
            attempt = LOGIN_ATTEMPTS.get(ip)
            if attempt and attempt.get("locked_until") and utc_now() < attempt["locked_until"]:
                return self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "message": "ลองเข้าสู่ระบบผิดหลายครั้ง กรุณารอสักครู่"})

            username = str(body.get("username", "")).strip()
            password = str(body.get("password", ""))
            with get_db() as conn:
                row = conn.execute("SELECT * FROM admins WHERE username = ?", (username,)).fetchone()
                if not row or not verify_password(password, row["password_hash"]):
                    cur = LOGIN_ATTEMPTS.get(ip, {"count": 0, "locked_until": None})
                    cur["count"] += 1
                    if cur["count"] >= 5:
                        cur["locked_until"] = utc_now() + timedelta(minutes=15)
                        cur["count"] = 0
                        log_security_event(ip, "BRUTE_FORCE_LOCKOUT", f"user={username}", conn=conn)
                    LOGIN_ATTEMPTS[ip] = cur
                    log_security_event(ip, "LOGIN_FAILED", f"user={username}", conn=conn)
                    return self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"})
                LOGIN_ATTEMPTS.pop(ip, None)
                token = secrets.token_urlsafe(32)
                role = row["role"] if "role" in row.keys() else "Owner"
                exp = utc_now() + timedelta(hours=12)
                SESSIONS[token] = {"username": row["username"], "role": role, "expires_at": exp}
                conn.execute(
                    "INSERT OR REPLACE INTO admin_sessions (token_hash, username, role, ip, expires_at) VALUES (?, ?, ?, ?, ?)",
                    (_hash_token(token), row["username"], role, ip, exp.isoformat()),
                )
                log_security_event(ip, "LOGIN_SUCCESS", f"user={row['username']}", conn=conn)
            return self._send_json(HTTPStatus.OK, {"ok": True, "token": token, "username": row["username"], "role": role})

        if path == "/api/auth/logout":
            auth_header = self.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                tok = auth_header[7:].strip()
                SESSIONS.pop(tok, None)
                with get_db() as conn:
                    conn.execute("DELETE FROM admin_sessions WHERE token_hash = ?", (_hash_token(tok),))
            return self._send_json(HTTPStatus.OK, {"ok": True})

        # ==================== Client Auth API (/api/1.2) ====================
        if path == "/api/1.2":
            req_type = str(body.get("type", "")).strip()
            name = str(body.get("name", "")).strip()
            ownerid = str(body.get("ownerid", "")).strip()
            secret = str(body.get("secret", "")).strip()
            sessionid = str(body.get("sessionid", "")).strip()
            enckey = str(body.get("enckey", "")).strip()

            def send_signed(status: int, payload: dict, app_secret: str = "", enc: str = "") -> None:
                raw_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                sig_key = f"{enc}-{app_secret}" if (enc and app_secret) else (app_secret or enc)
                sig = hmac.new(sig_key.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest() if sig_key else None
                self._send_json(status, payload, signature=sig)

            with get_db() as conn:
                app = conn.execute(
                    "SELECT * FROM apps WHERE (name = ? AND owner_id = ?) OR app_id = ?",
                    (name, ownerid, body.get("app_id", "")),
                ).fetchone()
                if not app:
                    return send_signed(HTTPStatus.NOT_FOUND, {"success": False, "message": "Invalid application"})
                if secret and not hmac.compare_digest(app["app_secret"], secret):
                    return send_signed(HTTPStatus.UNAUTHORIZED, {"success": False, "message": "Invalid application secret"})
                if app["status"] != "active":
                    return send_signed(HTTPStatus.FORBIDDEN, {"success": False, "message": "Application paused"}, app["app_secret"], enckey)

                sess_obj = CLIENT_SESSIONS.get(sessionid, {})
                active_enc = enckey or sess_obj.get("enckey", "")

                if req_type == "init":
                    new_sid = secrets.token_hex(16)
                    CLIENT_SESSIONS[new_sid] = {"app_id": app["app_id"], "enckey": enckey, "secret": app["app_secret"]}
                    log_security_event(ip, "CLIENT_INIT", f"app={app['name']}", conn=conn)
                    num_keys = conn.execute("SELECT COUNT(*) AS c FROM licenses WHERE app_id = ?", (app["app_id"],)).fetchone()["c"]
                    return send_signed(
                        HTTPStatus.OK,
                        {
                            "success": True,
                            "message": "Initialized",
                            "sessionid": new_sid,
                            "newSession": True,
                            "nonce": secrets.token_hex(16),
                            "appinfo": {
                                "numUsers": str(num_keys),
                                "numOnlineUsers": "1",
                                "numKeys": str(num_keys),
                                "version": app["version"],
                                "customerPanelLink": "",
                            },
                        },
                        app["app_secret"],
                        enckey,
                    )

                if req_type == "license":
                    key_str = str(body.get("key", "")).strip()
                    hwid = str(body.get("hwid", "")).strip()
                    lic = conn.execute("SELECT * FROM licenses WHERE license_key = ? AND app_id = ?", (key_str, app["app_id"])).fetchone()
                    if not lic:
                        log_security_event(ip, "CLIENT_LOGIN_FAIL", f"key={key_str} reason=invalid", conn=conn)
                        return send_signed(HTTPStatus.NOT_FOUND, {"success": False, "message": "Invalid license key"}, app["app_secret"], active_enc)
                    if lic["status"] == "banned":
                        log_security_event(ip, "CLIENT_LOGIN_FAIL", f"key={key_str} reason=banned", conn=conn)
                        return send_signed(HTTPStatus.FORBIDDEN, {"success": False, "message": "License key is banned"}, app["app_secret"], active_enc)
                    if lic["expires_at"] and lic["expires_at"] < iso_now():
                        conn.execute("UPDATE licenses SET status = 'expired' WHERE id = ?", (lic["id"],))
                        return send_signed(HTTPStatus.FORBIDDEN, {"success": False, "message": "License key expired"}, app["app_secret"], active_enc)

                    if not lic["hwid"]:
                        if hwid:
                            exp = lic["expires_at"]
                            if not exp and lic["duration_days"] > 0:
                                exp = (utc_now() + timedelta(days=lic["duration_days"])).isoformat()
                            conn.execute(
                                "UPDATE licenses SET hwid = ?, last_ip = ?, expires_at = ? WHERE id = ?",
                                (hwid, ip, exp, lic["id"]),
                            )
                    elif lic["hwid"] != hwid and hwid:
                        log_security_event(ip, "CLIENT_HWID_MISMATCH", f"key={key_str}", conn=conn)
                        return send_signed(HTTPStatus.FORBIDDEN, {"success": False, "message": "HWID mismatch"}, app["app_secret"], active_enc)
                    log_security_event(ip, "CLIENT_LOGIN_OK", f"key={key_str}", conn=conn)

                    vars_map = {
                        r["var_name"]: r["var_value"]
                        for r in conn.execute("SELECT var_name, var_value FROM global_vars WHERE app_id = ?", (app["app_id"],)).fetchall()
                    }
                    exp_ts = str(int(datetime.fromisoformat(lic["expires_at"]).timestamp())) if lic["expires_at"] else "1999999999"
                    created_ts = str(int(datetime.fromisoformat(lic["created_at"]).timestamp()))
                    return send_signed(
                        HTTPStatus.OK,
                        {
                            "success": True,
                            "message": "Logged in!",
                            "info": {
                                "username": key_str,
                                "subscriptions": [{"subscription": "default", "key": key_str, "expiry": exp_ts, "timeleft": 999999}],
                                "ip": ip,
                                "hwid": hwid or lic["hwid"] or "",
                                "createdate": created_ts,
                                "lastlogin": str(int(utc_now().timestamp())),
                            },
                            "vars": vars_map,
                        },
                        app["app_secret"],
                        active_enc,
                    )

                if req_type in ("var", "getvar"):
                    var_name = str(body.get("varid") or body.get("var") or "").strip()
                    v = conn.execute("SELECT var_value FROM global_vars WHERE app_id = ? AND var_name = ?", (app["app_id"], var_name)).fetchone()
                    if not v:
                        return send_signed(HTTPStatus.NOT_FOUND, {"success": False, "message": "Variable not found"}, app["app_secret"], active_enc)
                    return send_signed(HTTPStatus.OK, {"success": True, "message": v["var_value"], "response": v["var_value"]}, app["app_secret"], active_enc)

                if req_type in ("check", "checkblacklist", "log"):
                    return send_signed(HTTPStatus.OK, {"success": True, "message": "OK"}, app["app_secret"], active_enc)

            return send_signed(HTTPStatus.BAD_REQUEST, {"success": False, "message": "Unknown type"})

        # ==================== Admin Endpoints ====================
        if not self._require_admin():
            return

        if path == "/api/admin/ip-ban":
            target_ip = str(body.get("ip", "")).strip()
            reason = str(body.get("reason", "Manual ban")).strip()
            if not target_ip:
                return self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "กรุณาระบุ IP"})
            with get_db() as conn:
                conn.execute("INSERT OR REPLACE INTO ip_blacklist (ip, reason, created_at) VALUES (?, ?, ?)", (target_ip, reason, iso_now()))
            BANNED_IPS_CACHE.add(target_ip)
            log_security_event(ip, "IP_BAN", f"target={target_ip} reason={reason}")
            return self._send_json(HTTPStatus.OK, {"ok": True})

        if path == "/api/admin/ip-unban":
            target_ip = str(body.get("ip", "")).strip()
            with get_db() as conn:
                conn.execute("DELETE FROM ip_blacklist WHERE ip = ?", (target_ip,))
            BANNED_IPS_CACHE.discard(target_ip)
            log_security_event(ip, "IP_UNBAN", f"target={target_ip}")
            return self._send_json(HTTPStatus.OK, {"ok": True})

        if path == "/api/admin/restore":
            with DB_WRITE_LOCK:
                with get_db() as conn:
                    if isinstance(body.get("apps"), list):
                        conn.execute("DELETE FROM apps")
                        for a in body["apps"]:
                            if not isinstance(a, dict):
                                continue
                            conn.execute(
                                "INSERT OR REPLACE INTO apps (name, owner_id, app_id, app_secret, version, security_mode, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                                (a.get("name", "App"), a.get("owner_id", ""), a.get("app_id", ""), a.get("app_secret", ""), a.get("version", "1.0"), a.get("security_mode", "compat"), a.get("status", "active"), a.get("created_at") or iso_now()),
                            )
                    if isinstance(body.get("global_vars"), list):
                        conn.execute("DELETE FROM global_vars")
                        for v in body["global_vars"]:
                            if not isinstance(v, dict):
                                continue
                            conn.execute(
                                "INSERT OR REPLACE INTO global_vars (app_id, var_name, var_value, updated_at) VALUES (?, ?, ?, ?)",
                                (v.get("app_id", ""), v.get("var_name", ""), v.get("var_value", ""), v.get("updated_at") or iso_now()),
                            )
                    if isinstance(body.get("licenses"), list):
                        conn.execute("DELETE FROM licenses")
                        for l in body["licenses"]:
                            if not isinstance(l, dict):
                                continue
                            conn.execute(
                                "INSERT OR REPLACE INTO licenses (app_id, license_key, note, duration_days, status, hwid, last_ip, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (l.get("app_id", ""), l.get("license_key", ""), l.get("note", ""), int(l.get("duration_days") or 0), l.get("status", "active"), l.get("hwid"), l.get("last_ip"), l.get("expires_at"), l.get("created_at") or iso_now()),
                            )
                    if isinstance(body.get("ip_blacklist"), list):
                        conn.execute("DELETE FROM ip_blacklist")
                        BANNED_IPS_CACHE.clear()
                        for b in body["ip_blacklist"]:
                            if not isinstance(b, dict) or not b.get("ip"):
                                continue
                            conn.execute(
                                "INSERT OR REPLACE INTO ip_blacklist (ip, reason, created_at) VALUES (?, ?, ?)",
                                (b["ip"], b.get("reason", ""), b.get("created_at") or iso_now()),
                            )
                            BANNED_IPS_CACHE.add(b["ip"])
                    log_security_event(ip, "BACKUP_RESTORE", f"apps={len(body.get('apps') or [])} keys={len(body.get('licenses') or [])}", conn=conn)
            return self._send_json(HTTPStatus.OK, {"ok": True})

        if path == "/api/admin/apps":
            action = str(body.get("action", "create"))
            with get_db() as conn:
                if action == "create":
                    name = str(body.get("name", "")).strip()
                    version = str(body.get("version", "1.0")).strip() or "1.0"
                    if not name:
                        return self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "กรุณากรอกชื่อแอป"})
                    conn.execute(
                        "INSERT INTO apps (name, owner_id, app_id, app_secret, version, security_mode, status, created_at) VALUES (?, ?, ?, ?, ?, 'compat', 'active', ?)",
                        (name, secrets.token_hex(12), secrets.token_hex(12), secrets.token_hex(32), version, iso_now()),
                    )
                    log_security_event(ip, "APP_CREATE", f"name={name}", conn=conn)
                elif action == "toggle_strict":
                    aid = int(body.get("id", 0))
                    row = conn.execute("SELECT security_mode FROM apps WHERE id = ?", (aid,)).fetchone()
                    if row:
                        nxt = "strict" if row["security_mode"] == "compat" else "compat"
                        conn.execute("UPDATE apps SET security_mode = ? WHERE id = ?", (nxt, aid))
                elif action == "delete":
                    aid = int(body.get("id", 0))
                    conn.execute("DELETE FROM apps WHERE id = ?", (aid,))
            return self._send_json(HTTPStatus.OK, {"ok": True})

        if path == "/api/admin/variables":
            action = str(body.get("action", "save"))
            with get_db() as conn:
                if action == "save":
                    vid = body.get("id")
                    app_id = str(body.get("app_id", "")).strip()
                    var_name = str(body.get("var_name", "")).strip()
                    var_value = str(body.get("var_value", ""))
                    if not app_id or not var_name:
                        return self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "กรุณากรอกข้อมูลให้ครบ"})
                    if vid:
                        conn.execute(
                            "UPDATE global_vars SET app_id = ?, var_name = ?, var_value = ?, updated_at = ? WHERE id = ?",
                            (app_id, var_name, var_value, iso_now(), int(vid)),
                        )
                    else:
                        conn.execute(
                            "INSERT OR REPLACE INTO global_vars (app_id, var_name, var_value, updated_at) VALUES (?, ?, ?, ?)",
                            (app_id, var_name, var_value, iso_now()),
                        )
                    log_security_event(ip, "VAR_SAVE", f"var={var_name}", conn=conn)
                elif action == "delete":
                    vid = int(body.get("id", 0))
                    conn.execute("DELETE FROM global_vars WHERE id = ?", (vid,))
                    log_security_event(ip, "VAR_DELETE", f"id={vid}", conn=conn)
            return self._send_json(HTTPStatus.OK, {"ok": True})

        if path == "/api/admin/files/delete":
            fid = int(body.get("id", 0))
            with get_db() as conn:
                row = conn.execute("SELECT stored_name FROM hosted_files WHERE id = ?", (fid,)).fetchone()
                if row:
                    fpath = UPLOADS_DIR / row["stored_name"]
                    if fpath.exists():
                        fpath.unlink()
                    conn.execute("DELETE FROM hosted_files WHERE id = ?", (fid,))
                    log_security_event(ip, "FILE_DELETE", f"id={fid}", conn=conn)
            return self._send_json(HTTPStatus.OK, {"ok": True})

        if path == "/api/admin/licenses/generate":
            app_id = str(body.get("app_id", "")).strip()
            custom_key = str(body.get("custom_key", "")).strip()
            prefix = str(body.get("prefix", "KEY-")).strip() or "KEY-"
            days = max(int(body.get("days", 30)), 0)
            count = min(max(int(body.get("count", 1)), 1), 100)
            note = str(body.get("note", "")).strip()
            if not app_id:
                return self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "กรุณาเลือกแอปพลิเคชัน"})

            created = []
            expires_at = (utc_now() + timedelta(days=days)).isoformat() if days > 0 else None
            with get_db() as conn:
                if custom_key:
                    exists = conn.execute("SELECT id FROM licenses WHERE license_key = ?", (custom_key,)).fetchone()
                    if exists:
                        return self._send_json(HTTPStatus.CONFLICT, {"ok": False, "message": "มีคีย์นี้อยู่ในระบบแล้ว"})
                    conn.execute(
                        "INSERT INTO licenses (app_id, license_key, note, duration_days, status, expires_at, created_at) VALUES (?, ?, ?, ?, 'active', ?, ?)",
                        (app_id, custom_key, note, days, expires_at, iso_now()),
                    )
                    created.append(custom_key)
                else:
                    for _ in range(count):
                        k = generate_key(prefix)
                        conn.execute(
                            "INSERT INTO licenses (app_id, license_key, note, duration_days, status, expires_at, created_at) VALUES (?, ?, ?, ?, 'active', ?, ?)",
                            (app_id, k, note, days, expires_at, iso_now()),
                        )
                        created.append(k)
            log_security_event(ip, "KEY_CREATE", f"count={len(created)} prefix={custom_key or prefix}")
            return self._send_json(HTTPStatus.CREATED, {"ok": True, "keys": created})

        if path == "/api/admin/licenses/action":
            lid = int(body.get("id", 0))
            action = str(body.get("action", ""))
            with get_db() as conn:
                row = conn.execute("SELECT * FROM licenses WHERE id = ?", (lid,)).fetchone()
                if not row:
                    return self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "ไม่พบคีย์"})
                if action == "reset_hwid":
                    conn.execute("UPDATE licenses SET hwid = NULL WHERE id = ?", (lid,))
                elif action == "ban":
                    nxt = "active" if row["status"] == "banned" else "banned"
                    conn.execute("UPDATE licenses SET status = ? WHERE id = ?", (nxt, lid))
                elif action == "delete":
                    conn.execute("DELETE FROM licenses WHERE id = ?", (lid,))
            log_security_event(ip, "KEY_ACTION", f"id={lid} action={action}")
            return self._send_json(HTTPStatus.OK, {"ok": True})

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "ไม่พบหน้านี้"})


if __name__ == "__main__":
    init_db()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), StartAuthHandler)
    print(f"2002auth running on http://0.0.0.0:{PORT}")
    print(f"Default Admin -> username: {DEFAULT_ADMIN_USER} | password: {DEFAULT_ADMIN_PASS}")
    server.serve_forever()
