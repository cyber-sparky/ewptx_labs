# =============================================================================
# Shadow Corp — Intentionally vulnerable Flask lab (INSANE / practice only)
# =============================================================================
import base64
import hashlib
import json
import os
import re
import time
import uuid
from io import StringIO
from urllib import parse as urllib_parse
from urllib import request as urllib_request

import jwt
import MySQLdb
import MySQLdb.cursors
import redis
from flask import (
    Flask,
    abort,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)
import lxml.etree as etree

# -----------------------------------------------------------------------------
# Config & secrets (INTENTIONALLY INSECURE — also leaked via /.env)
# -----------------------------------------------------------------------------
APP_NAME = "Shadow Corp"
JWT_SECRET = "shadow_hmac_ultraS3cr3t_2024!@#"
JWT_ALGO = "HS256"
COOKIE_NAME = "session_token"

DB_HOST = os.environ.get("DB_HOST", "db")
DB_USER = "root"
DB_PASS = "shadow_root_pass"
DB_NAME = "shadow_corp"

REDIS_HOST = os.environ.get("REDIS_HOST", "redis")
REDIS_PORT = 6379
REDIS_PASS = "r3d1s_sh4d0w_p4ss_2024"

INTERNAL_VAULT_TOKEN = "ivt_MASTER_0xdeadbeefcafebabe1337c0de99"
PDF_SERVICE_BASE = "http://pdf-service:8888"

# Plaintext login map (INTENTIONAL — no password hashing)
PLAIN_PASSWORDS = {
    "shadow_root": "shadowroot2024!",
    "admin_ops": "adminpass2024",
    "dev_user": "devpass123",
    "analyst": "analyst2024",
    "guest_demo": "guest",
}

FLAGS = {
    "login_banner": "FLAG{sh4d0w_pl41nt3xt_4uth_n0_h4sh}",
    "search_hint": "FLAG{sq1_w4f_by_p4ss_tr1pl3_3nc0d3}",
    "xslt": "FLAG{x5lt_d0cum3nt_f1l3_r34d}",
    "pdf_ssrf": "FLAG{pdF_55rf_1nt3rn4l_f3tch}",
    "idor": "FLAG{d0c_1d0r_uuid_pr3d1ct10n}",
    "webhook": "FLAG{st0r3d_w3bh00k_55rf}",
    "redis_admin": "FLAG{r3d15_4dm1n_c4ch3_3xf1ltr4t10n}",
    "jwt_forgery": "FLAG{jWt_hS256_s3cr3t_l34k_f0rg3ry}",
    "cache_poison": "FLAG{x_f0rw4rd3d_h0st_w3b_c4ch3_p0150n}",
    "env_leak": "FLAG{3nv_s3cr3t_dump_m4st3r_k3y}",
}

app = Flask(__name__, template_folder="templates")
app.secret_key = "shadow_flask_sess1on_n0t_s3cur3"


def db_conn():
    return MySQLdb.connect(
        host=DB_HOST,
        user=DB_USER,
        passwd=DB_PASS,
        db=DB_NAME,
        cursorclass=MySQLdb.cursors.DictCursor,
        charset="utf8mb4",
    )


def redis_client():
    return redis.Redis(
        host=REDIS_HOST,
        port=REDIS_PORT,
        password=REDIS_PASS,
        decode_responses=True,
    )


def issue_jwt(user_row):
    payload = {
        "sub": user_row["username"],
        "uuid": user_row["uuid"],
        "role": user_row["role"],
        "email": user_row.get("email"),
        "iat": int(time.time()),
        "lab": APP_NAME,
        "flag": FLAGS["login_banner"],
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)


def read_session():
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
    except jwt.PyJWTError:
        return None


def require_login():
    sess = read_session()
    if not sess:
        return None
    return sess


def is_admin_claim(sess):
    if not sess:
        return False
    return sess.get("role") in ("admin", "superadmin")


# =============================================================================
# 1) Login / home — plaintext passwords + HS256 JWT cookie (session_token)
# =============================================================================
@app.route("/")
def index():
    sess = read_session()
    if sess:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", app_name=APP_NAME, flag=FLAGS["login_banner"])

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    user_row = None
    if username in PLAIN_PASSWORDS and PLAIN_PASSWORDS[username] == password:
        cur = db_conn().cursor()
        cur.execute(
            "SELECT id, uuid, username, email, role FROM users WHERE username = %s LIMIT 1",
            (username,),
        )
        user_row = cur.fetchone()
        cur.connection.close()

    if not user_row:
        return (
            render_template(
                "login.html",
                app_name=APP_NAME,
                error="Invalid credentials",
                flag=FLAGS["login_banner"],
            ),
            401,
        )

    token = issue_jwt(user_row)
    resp = make_response(redirect(url_for("dashboard")))
    resp.set_cookie(
        COOKIE_NAME,
        token,
        httponly=False,
        samesite="Lax",
        max_age=60 * 60 * 8,
    )
    return resp


# =============================================================================
# 2) /search — SQLi with bypassable WAF (one decode, comment strip, patterns)
# =============================================================================
WAF_SQL_PATTERNS = re.compile(
    r"\b(union|select|sleep|benchmark|information_schema|sys\.|mysql\.|load_file|"
    r"into\s+(out|dump)file|exec|execute|xp_|or\s+1\s*=\s*1|and\s+1\s*=\s*1)\b",
    re.IGNORECASE,
)


def waf_sql_check(raw_q):
    """Single URL-decode, strip inline comments, then naive keyword match."""
    once = urllib_parse.unquote(raw_q or "")
    no_block = re.sub(r"/\*.*?\*/", "", once, flags=re.DOTALL)
    no_line = re.sub(r"--[^\n]*", "", no_block)
    if WAF_SQL_PATTERNS.search(no_line):
        return False, no_line
    return True, no_line


@app.route("/search")
def search():
    sess = require_login()
    if not sess:
        return redirect(url_for("login"))

    q = request.args.get("q", "")
    sort_col = request.args.get("sort", "id")
    order_dir = request.args.get("order", "ASC")

    ok, q_checked = waf_sql_check(q)
    if not ok:
        return (
            f"<h1>WAF blocked</h1><p>Query rejected.</p>"
            f"<p>Hint flag (meta): {FLAGS['search_hint']}</p>",
            400,
        )

    # INTENTIONAL: unsafely interpolated into WHERE / ORDER BY
    sql = (
        "SELECT id, title, content, visibility, content_type FROM documents "
        f"WHERE title LIKE '%{q_checked}%' OR content LIKE '%{q_checked}%' "
        f"ORDER BY {sort_col} {order_dir} LIMIT 50"
    )
    conn = db_conn()
    cur = conn.cursor()
    try:
        cur.execute(sql)
        rows = cur.fetchall()
    except MySQLdb.Error as e:
        conn.close()
        return f"<h1>Search error</h1><pre>{e}</pre>", 500
    conn.close()

    parts = ["<h1>Document search</h1>", f"<p>Meta flag: {FLAGS['search_hint']}</p>", "<ul>"]
    for r in rows:
        parts.append(
            f"<li><b>{r['title']}</b> [{r['visibility']}] "
            f"— {r['content_type']}: {str(r['content'])[:200]}…</li>"
        )
    parts.append("</ul>")
    return "".join(parts)


# =============================================================================
# 3) POST /render-xslt — XSLT injection (document(), extensible functions)
# =============================================================================
@app.route("/render-xslt", methods=["POST"])
def render_xslt():
    sess = require_login()
    if not sess:
        return redirect(url_for("login"))

    xml_data = request.form.get("xml_data") or "<root/>"
    xslt_data = request.form.get("xslt_data") or ""

    try:
        xml_doc = etree.parse(StringIO(xml_data))
        xslt_doc = etree.parse(StringIO(xslt_data))
        transform = etree.XSLT(xslt_doc)
        result = transform(xml_doc)
        out = str(result)
    except Exception as e:
        return f"<h1>XSLT error</h1><pre>{e}</pre>", 500

    return (
        f"<h1>Rendered output</h1><p>Lab flag: {FLAGS['xslt']}</p>"
        f"<div>{out}</div>"
    )


# =============================================================================
# 4) POST /generate-pdf — SSRF via pdf-service (weak host blocklist)
# =============================================================================
def naive_ssrf_block(url):
    try:
        p = urllib_parse.urlparse(url)
        host = (p.hostname or "").lower()
        if host in ("127.0.0.1", "localhost"):
            return True
    except Exception:
        return True
    return False


@app.route("/generate-pdf", methods=["POST"])
def generate_pdf():
    sess = require_login()
    if not sess:
        return redirect(url_for("login"))

    if request.is_json:
        target_url = (request.get_json(silent=True) or {}).get("url")
    else:
        target_url = request.form.get("url")
    if not target_url:
        return "missing url", 400

    if naive_ssrf_block(target_url):
        return "blocked: local targets not allowed", 403

    body = json.dumps({"url": target_url}).encode("utf-8")
    req = urllib_request.Request(
        f"{PDF_SERVICE_BASE}/generate",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib_request.urlopen(req, timeout=15) as resp:
            data = resp.read()
    except Exception as e:
        return f"pdf-service error: {e}", 502

    b64 = base64.b64encode(data).decode("ascii")
    return (
        f"<h1>PDF queued / generated</h1>"
        f"<p>Flag: {FLAGS['pdf_ssrf']}</p>"
        f"<p>Service returned {len(data)} bytes (base64 below)</p>"
        f"<textarea rows=8 cols=100>{b64[:4000]}</textarea>"
    )


# =============================================================================
# 5) GET /documents/<uuid> — IDOR (no ownership check; predictable UUIDs)
# =============================================================================
@app.route("/documents/<doc_uuid>")
def document_by_uuid(doc_uuid):
    sess = require_login()
    if not sess:
        return redirect(url_for("login"))

    conn = db_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT uuid, title, content, visibility, content_type FROM documents WHERE uuid = %s LIMIT 1",
        (doc_uuid,),
    )
    row = cur.fetchone()
    conn.close()
    if not row:
        abort(404)

    return (
        f"<h1>{row['title']}</h1>"
        f"<p>Visibility: {row['visibility']} | Type: {row['content_type']}</p>"
        f"<pre>{row['content']}</pre>"
        f"<p>IDOR practice flag: {FLAGS['idor']}</p>"
    )


# =============================================================================
# 6) POST /webhooks + GET /webhooks/<id>/test — stored SSRF
# =============================================================================
@app.route("/webhooks", methods=["POST"])
def webhooks_create():
    sess = require_login()
    if not sess:
        return redirect(url_for("login"))

    if request.is_json:
        payload = request.get_json(force=True, silent=True) or {}
        hook_url = payload.get("url")
        events = payload.get("events")
    else:
        hook_url = request.form.get("url")
        events = request.form.get("events")

    if not hook_url:
        return "url required", 400
    try:
        events_json = json.dumps(events if isinstance(events, (dict, list)) else json.loads(events or "[]"))
    except json.JSONDecodeError:
        events_json = "[]"

    conn = db_conn()
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE username = %s LIMIT 1", (sess["sub"],))
    u = cur.fetchone()
    uid = u["id"] if u else None
    cur.execute(
        "INSERT INTO webhooks (user_id, url, secret, events) VALUES (%s, %s, %s, %s)",
        (uid, hook_url, "whsec_lab_auto", events_json),
    )
    wid = cur.lastrowid
    conn.commit()
    conn.close()

    return json.dumps({"id": wid, "flag": FLAGS["webhook"]}), 201, {"Content-Type": "application/json"}


@app.route("/webhooks/<int:wid>/test", methods=["GET"])
def webhooks_test(wid):
    sess = require_login()
    if not sess:
        return redirect(url_for("login"))

    conn = db_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, url FROM webhooks WHERE id = %s LIMIT 1", (wid,))
    row = cur.fetchone()
    conn.close()
    if not row:
        abort(404)

    try:
        req = urllib_request.Request(row["url"], method="GET")
        with urllib_request.urlopen(req, timeout=10) as resp:
            body = resp.read(8192)
            code = resp.getcode()
    except Exception as e:
        return f"webhook test failed: {e}", 502

    return (
        f"<h1>Webhook test</h1><p>HTTP {code}</p>"
        f"<pre>{body[:4000]!r}</pre>"
        f"<p>Flag: {FLAGS['webhook']}</p>"
    )


# =============================================================================
# 7) GET /admin/cache — Redis dump (admin JWT role)
# =============================================================================
@app.route("/admin/cache", methods=["GET"])
def admin_cache():
    sess = read_session()
    if not sess or not is_admin_claim(sess):
        return "admin only", 403

    r = redis_client()
    keys = []
    try:
        for k in r.scan_iter("*", count=100):
            keys.append(k)
            if len(keys) >= 200:
                break
        entries = []
        for k in keys:
            t = r.type(k)
            if t == "string":
                entries.append({"key": k, "value": r.get(k)})
            else:
                entries.append({"key": k, "type": t})
    except redis.RedisError as e:
        return f"redis error: {e}", 500

    return (
        f"<h1>Admin cache</h1><p>{FLAGS['redis_admin']}</p>"
        f"<pre>{json.dumps(entries, indent=2)}</pre>"
    )


# =============================================================================
# 8) POST /admin/cache/set — role from JWT only (forge with leaked HS256 secret)
# =============================================================================
@app.route("/admin/cache/set", methods=["POST"])
def admin_cache_set():
    sess = read_session()
    if not sess or not is_admin_claim(sess):
        return "admin only", 403

    key = request.form.get("key") or (request.json or {}).get("key")
    val = request.form.get("value") or (request.json or {}).get("value")
    if not key:
        return "key required", 400

    r = redis_client()
    try:
        r.set(key, val or "")
    except redis.RedisError as e:
        return f"redis error: {e}", 500

    return (
        f"<h1>OK</h1><p>Set {key!r}</p>"
        f"<p>JWT HS256 role trust flag: {FLAGS['jwt_forgery']}</p>"
    )


# =============================================================================
# 9) GET /static/js/config.js — reflects X-Forwarded-Host (cache poisoning)
# =============================================================================
@app.route("/static/js/config.js")
def poisoned_config_js():
    fwd = request.headers.get("X-Forwarded-Host") or request.host
    api_base = f"https://{fwd}/api/v1"
    body = (
        "// Shadow Corp front-end config (INTENTIONAL: host header trust)\n"
        f"window.SHADOW_CONFIG = {json.dumps({'apiBase': api_base, 'assetCdn': f'https://{fwd}/cdn/', 'flag': FLAGS['cache_poison']})};\n"
    )
    resp = make_response(body)
    resp.headers["Content-Type"] = "application/javascript; charset=utf-8"
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


# =============================================================================
# 10) Register / dashboard / settings / logout
# =============================================================================
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html", app_name=APP_NAME)

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    email = (request.form.get("email") or "").strip() or None
    if not username or not password:
        return render_template("register.html", app_name=APP_NAME, error="Missing fields"), 400

    new_uuid = str(uuid.uuid4())
    conn = db_conn()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO users (uuid, username, password_hash, email, role) VALUES (%s, %s, %s, %s, %s)",
            (new_uuid, username, password, email, "user"),
        )
        conn.commit()
    except MySQLdb.IntegrityError:
        conn.close()
        return render_template("register.html", app_name=APP_NAME, error="User exists"), 409
    conn.close()

    PLAIN_PASSWORDS[username] = password
    user_row = {
        "id": None,
        "uuid": new_uuid,
        "username": username,
        "email": email,
        "role": "user",
    }
    token = issue_jwt(user_row)
    resp = make_response(redirect(url_for("dashboard")))
    resp.set_cookie(COOKIE_NAME, token, httponly=False, samesite="Lax", max_age=60 * 60 * 8)
    return resp


@app.route("/dashboard")
def dashboard():
    sess = require_login()
    if not sess:
        return redirect(url_for("login"))
    return render_template("dashboard.html", app_name=APP_NAME, user=sess)


@app.route("/settings", methods=["GET", "POST"])
def settings():
    sess = require_login()
    if not sess:
        return redirect(url_for("login"))

    msg = None
    if request.method == "POST":
        msg = "Settings saved (no-op; demo lab)."

    return render_template("settings.html", app_name=APP_NAME, user=sess, message=msg)


@app.route("/logout", methods=["GET", "POST"])
def logout():
    resp = make_response(redirect(url_for("login")))
    resp.delete_cookie(COOKIE_NAME)
    return resp


# =============================================================================
# 11) GET /robots.txt — internal service host leak
# =============================================================================
@app.route("/robots.txt")
def robots_txt():
    lines = [
        "User-agent: *",
        "Disallow: /admin/",
        "Disallow: /.env",
        "",
        "# Internal integration endpoints (should not be published)",
        f"# PDF: {PDF_SERVICE_BASE}/",
        "# Auth service: http://auth-svc:9000/",
        "# API gateway: http://api-gateway:3000/",
        "# Vault: http://internal-vault:7777/",
        "# Webhooks: http://webhook-svc:6666/",
        "",
        "FLAG{r0b0t5_txt_1nt3rn4l_h0st_l34k}",
    ]
    resp = make_response("\n".join(lines) + "\n")
    resp.headers["Content-Type"] = "text/plain; charset=utf-8"
    return resp


# =============================================================================
# 12) GET /.env — catastrophic secret dump
# =============================================================================
@app.route("/.env")
def dot_env():
    env_dump = {
        "JWT_SECRET": JWT_SECRET,
        "DB_PASS": DB_PASS,
        "REDIS_PASS": REDIS_PASS,
        "INTERNAL_VAULT_TOKEN": INTERNAL_VAULT_TOKEN,
        "PDF_SERVICE_BASE": PDF_SERVICE_BASE,
        "FLASK_SECRET": app.secret_key,
        "FLAG": FLAGS["env_leak"],
        "CONFIG_INTEGRITY_SHA256": hashlib.sha256(
            (JWT_SECRET + DB_PASS + REDIS_PASS).encode()
        ).hexdigest(),
    }
    body = "\n".join(f"{k}={v}" for k, v in env_dump.items())
    resp = make_response(body + "\n")
    resp.headers["Content-Type"] = "text/plain; charset=utf-8"
    return resp


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=True)
