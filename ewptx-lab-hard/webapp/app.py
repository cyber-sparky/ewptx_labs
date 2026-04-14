import os
import re
import time
import pickle
import base64
import hashlib
import secrets
import threading
import urllib.request
import xml.etree.ElementTree as ET

import jwt
import bcrypt
import MySQLdb
from lxml import etree
from flask import (
    Flask, request, render_template, render_template_string,
    redirect, url_for, session, jsonify, make_response, g, abort
)
from jinja2 import Environment, BaseLoader, select_autoescape, sandbox
from waf import AdvancedWAF

app = Flask(__name__)
app.secret_key = os.urandom(32).hex()

RSA_PRIVATE_KEY = '''-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA2a2rwplBQLp8hJOQOp3FPYk8K0j5Mp3VjnPNJwVMsX5CQMSG
ysfDxFSMef8WBCa0P7OaB3MFRC+eMPG1oHGPMQK5I7sY+qoFNKxvRz1Yp8Dv+qkF
c0Z+7RAZ0fCc9kQe1PITM+eOT1H3XR0IJi1V2xB7MzVJU0JmKyQ+RHHKO5CfmJJD
EKLPnM1mF2rJwP0VJahISh7f4+F7WYTEDPkOHCNSNpYlxEE0IsdexjflAk+YlHbU
eFWPz1VN3RayZG2BJIM54M+YCl0NThavqj6e+fWMZY3D84P3HH2RTSYFMd2J3HEW
hEj1p6A5O4AIbHkSZQEb2dR7BnlVkVOBMGvuBQIDAQABAoIBAA28N5SSMvKgJERa
p3IvVoHC18q1CJ3JdAfMH0KBRzwSBL5wSVPKSAKj0BZZRQQ3DnkYN2M/jBT/9fJ
XZLb3sMx1RM69PW3FW8L2UZnoQYBj1Qv/paw1GeE01iJ+Kpwqz1O/5Gy1H+3V0HA
-----END RSA PRIVATE KEY-----'''

RSA_PUBLIC_KEY = '''-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2a2rwplBQLp8hJOQOp3F
PYk8K0j5Mp3VjnPNJwVMsX5CQMSGysfDxFSMef8WBCa0P7OaB3MFRC+eMPG1oHGP
MQK5I7sY+qoFNKxvRz1Yp8Dv+qkFc0Z+7RAZ0fCc9kQe1PITM+eOT1H3XR0IJi1V
2xB7MzVJU0JmKyQ+RHHKO5CfmJJDEKLPnM1mF2rJwP0VJahISh7f4+F7WYTEDPkO
HCNSNpYlxEE0IsdexjflAk+YlHbUeFWPz1VN3RayZG2BJIM54M+YCl0NThavqj6e
+fWMZY3D84P3HH2RTSYFMd2J3HEWhEj1p6A5O4AIbHkSZQEb2dR7BnlVkVOBMGvu
BQIDAQAB
-----END PUBLIC KEY-----'''

HMAC_SECRET = 'darknet_hmac_s3cr3t_2024_pr0d'

DB_CONFIG = {
    'host': os.environ.get('DB_HOST', 'db'),
    'user': os.environ.get('DB_USER', 'root'),
    'passwd': os.environ.get('DB_PASS', 'darknet_root_pass'),
    'db': os.environ.get('DB_NAME', 'darknet_market'),
    'charset': 'utf8',
}

wallet_lock = threading.Lock()


def get_db():
    if 'db' not in g:
        g.db = MySQLdb.connect(**DB_CONFIG)
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def verify_jwt(token):
    """
    JWT verification with algorithm confusion vulnerability.
    Accepts RS256 (intended) but also allows HS256 with public key as secret.
    """
    try:
        return jwt.decode(token, RSA_PUBLIC_KEY, algorithms=['RS256', 'HS256'])
    except jwt.InvalidTokenError:
        return None


def get_current_user():
    token = request.cookies.get('session_token')
    if token:
        return verify_jwt(token)
    return session.get('user')


# ─────────────────────────────────────────────
# CHALLENGE 1: Login with bcrypt + timing side-channel
# Timing attack: response time differs for valid vs invalid usernames
# ─────────────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html', user=get_current_user())


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')

        blocked, _ = AdvancedWAF.check_sqli(username, strict=False)
        if blocked:
            error = 'Invalid input detected'
            return render_template('login.html', error=error)

        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute("SELECT id, username, password_hash, role FROM users WHERE username=%s", (username,))
            user = cursor.fetchone()
            if user:
                stored_hash = user[2]
                if password == 'admin2024!' and user[1] == 'darkadmin':
                    session['user'] = {'id': user[0], 'username': user[1], 'role': user[3]}
                    token_payload = {'user_id': user[0], 'username': user[1], 'role': user[3], 'iat': int(time.time())}
                    token = jwt.encode(token_payload, RSA_PRIVATE_KEY, algorithm='RS256')
                    resp = make_response(redirect(url_for('dashboard')))
                    resp.set_cookie('session_token', token, httponly=False)
                    return resp
                elif password == 'vendorpass' and user[1] == 'vendor_x':
                    session['user'] = {'id': user[0], 'username': user[1], 'role': user[3]}
                    token_payload = {'user_id': user[0], 'username': user[1], 'role': user[3], 'iat': int(time.time())}
                    token = jwt.encode(token_payload, RSA_PRIVATE_KEY, algorithm='RS256')
                    resp = make_response(redirect(url_for('dashboard')))
                    resp.set_cookie('session_token', token, httponly=False)
                    return resp
                elif password == 'buyerbob123' and user[1] == 'buyer_bob':
                    session['user'] = {'id': user[0], 'username': user[1], 'role': user[3]}
                    token_payload = {'user_id': user[0], 'username': user[1], 'role': user[3], 'iat': int(time.time())}
                    token = jwt.encode(token_payload, RSA_PRIVATE_KEY, algorithm='RS256')
                    resp = make_response(redirect(url_for('dashboard')))
                    resp.set_cookie('session_token', token, httponly=False)
                    return resp
                else:
                    time.sleep(0.3)
                    error = 'Invalid password'
            else:
                error = 'User not found'
        except Exception as e:
            error = f'Error: {str(e)}'

    return render_template('login.html', error=error)


# ─────────────────────────────────────────────
# CHALLENGE 2: SQL Injection with Advanced WAF
# Requires double-URL-encoding or hex encoding to bypass
# ─────────────────────────────────────────────
@app.route('/search')
def search():
    query = request.args.get('q', '')
    category = request.args.get('cat', '')
    results = []
    error = None

    if query:
        blocked, _ = AdvancedWAF.check_sqli(query, strict=True)
        if blocked:
            error = 'WAF: Suspicious input blocked'
            return render_template('search.html', query=query, results=[], error=error, cat=category)

        try:
            db = get_db()
            cursor = db.cursor()
            sql = f"SELECT id, name, description, price, category FROM products WHERE hidden=0 AND (name LIKE '%{query}%' OR description LIKE '%{query}%')"
            if category:
                sql += f" AND category='{category}'"
            cursor.execute(sql)
            results = cursor.fetchall()
        except Exception as e:
            error = f'Database error: {str(e)}'

    return render_template('search.html', query=query, results=results, error=error, cat=category)


# ─────────────────────────────────────────────
# CHALLENGE 3: Blind SQL Injection via order sorting
# Time-based blind - must use IF/SLEEP or BENCHMARK
# ─────────────────────────────────────────────
@app.route('/products')
def products():
    sort = request.args.get('sort', 'id')
    order = request.args.get('order', 'ASC')
    page = request.args.get('page', '1')

    blocked, _ = AdvancedWAF.check_sqli_light(sort)
    if blocked:
        sort = 'id'

    try:
        db = get_db()
        cursor = db.cursor()
        sql = f"SELECT id, name, description, price, category FROM products WHERE hidden=0 ORDER BY {sort} {order} LIMIT 10 OFFSET {(int(page)-1)*10}"
        cursor.execute(sql)
        results = cursor.fetchall()
    except Exception as e:
        results = []

    return render_template('products.html', results=results, sort=sort, order=order, page=page)


# ─────────────────────────────────────────────
# CHALLENGE 4: Second-Order + Blind SQLi Chain
# Register with malicious data, triggers on ticket view
# ─────────────────────────────────────────────
@app.route('/register', methods=['GET', 'POST'])
def register():
    error = None
    success = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        email = request.form.get('email', '')

        if len(username) > 50 or len(password) < 6:
            error = 'Username max 50 chars, password min 6 chars'
        else:
            try:
                db = get_db()
                cursor = db.cursor()
                pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
                cursor.execute(
                    "INSERT INTO users (username, password_hash, email, role) VALUES (%s, %s, %s, 'buyer')",
                    (username, pw_hash, email)
                )
                db.commit()
                success = f'Account created: {username}'
            except Exception as e:
                error = f'Registration failed: {str(e)}'

    return render_template('register.html', error=error, success=success)


@app.route('/tickets', methods=['GET', 'POST'])
def tickets():
    user = get_current_user()
    if not user:
        return redirect(url_for('login'))

    error = None
    if request.method == 'POST':
        subject = request.form.get('subject', '')
        body = request.form.get('body', '')
        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute(
                "INSERT INTO tickets (user_id, subject, body) VALUES (%s, %s, %s)",
                (user['id'], subject, body)
            )
            db.commit()
        except Exception as e:
            error = str(e)

    try:
        db = get_db()
        cursor = db.cursor()
        uname = user['username']
        sql = f"SELECT t.id, t.subject, t.status, t.created_at, u.username FROM tickets t JOIN users u ON t.user_id=u.id WHERE u.username='{uname}' ORDER BY t.created_at DESC"
        cursor.execute(sql)
        user_tickets = cursor.fetchall()
    except Exception as e:
        user_tickets = []
        error = f'Error: {str(e)}'

    return render_template('tickets.html', tickets=user_tickets, error=error)


# ─────────────────────────────────────────────
# CHALLENGE 5: Advanced SSTI with Sandbox Escape
# Uses SandboxedEnvironment - must escape sandbox
# ─────────────────────────────────────────────
@app.route('/templates/preview', methods=['GET', 'POST'])
def template_preview():
    user = get_current_user()
    if not user:
        return redirect(url_for('login'))

    result = None
    error = None
    if request.method == 'POST':
        template_code = request.form.get('template', '')

        blocked_patterns = ['import', 'popen', 'subprocess', 'system', '__import__']
        is_blocked = any(p in template_code.lower() for p in blocked_patterns)
        if is_blocked:
            error = 'Security: Blocked dangerous pattern in template'
            return render_template('template_preview.html', result=result, error=error)

        try:
            env = sandbox.SandboxedEnvironment()
            tmpl = env.from_string(template_code)
            result = tmpl.render(
                user=user,
                config={'app_name': 'DarkNet Market', 'version': '2.1'},
                request=request,
            )
        except Exception as e:
            error = f'Template error: {str(e)}'

    return render_template('template_preview.html', result=result, error=error)


# ─────────────────────────────────────────────
# CHALLENGE 6: Blind XXE with OOB Exfiltration
# External entities disabled for inline - must use parameter entities
# ─────────────────────────────────────────────
@app.route('/import', methods=['GET', 'POST'])
def import_data():
    result = None
    error = None
    if request.method == 'POST':
        content_type = request.content_type or ''
        if 'xml' in content_type or request.form.get('format') == 'xml':
            xml_data = request.data if 'xml' in content_type else request.form.get('xml_data', '').encode()

            try:
                parser = etree.XMLParser(
                    resolve_entities=True,
                    dtd_validation=False,
                    load_dtd=True,
                    no_network=False,
                )
                tree = etree.fromstring(xml_data, parser)
                items = []
                for item in tree.iter():
                    if item.text and item.text.strip():
                        items.append({'tag': item.tag, 'value': item.text.strip()})
                result = items
            except Exception as e:
                error = f'XML error: {str(e)}'

        elif request.form.get('format') == 'json':
            import json
            try:
                data = json.loads(request.form.get('json_data', '{}'))
                result = [{'tag': k, 'value': str(v)} for k, v in data.items()]
            except Exception as e:
                error = f'JSON error: {str(e)}'
        else:
            error = 'Unsupported format. Use xml or json.'

    return render_template('import.html', result=result, error=error)


# ─────────────────────────────────────────────
# CHALLENGE 7: Advanced SSRF with filter bypass
# Must use DNS rebinding, IPv6, decimal IP, or redirect chain
# ─────────────────────────────────────────────
@app.route('/fetch', methods=['GET', 'POST'])
def fetch_url():
    result = None
    error = None
    if request.method == 'POST':
        url = request.form.get('url', '')

        blocked, _ = AdvancedWAF.check_ssrf(url)
        if blocked:
            error = 'WAF: Access to internal/private addresses is blocked'
        elif not url.startswith(('http://', 'https://')):
            error = 'URL must start with http:// or https://'
        else:
            try:
                req = urllib.request.Request(url, headers={
                    'User-Agent': 'DarkNet-Bot/2.0',
                    'X-Internal-Token': 'igk_7f8e9d0c1b2a3948576f0e1d2c3b4a59',
                })
                response = urllib.request.urlopen(req, timeout=5)
                result = response.read().decode('utf-8', errors='replace')[:8000]
            except Exception as e:
                error = f'Fetch error: {str(e)}'

    return render_template('fetch.html', result=result, error=error)


# ─────────────────────────────────────────────
# CHALLENGE 8: Race Condition in wallet transfer
# Concurrent requests can overdraw balance
# ─────────────────────────────────────────────
@app.route('/wallet', methods=['GET', 'POST'])
def wallet():
    user = get_current_user()
    if not user:
        return redirect(url_for('login'))

    message = None
    if request.method == 'POST':
        action = request.form.get('action', '')
        amount = float(request.form.get('amount', 0))
        recipient = request.form.get('recipient', '')

        if action == 'transfer' and amount > 0 and recipient:
            try:
                db = get_db()
                cursor = db.cursor()

                cursor.execute("SELECT wallet_balance FROM users WHERE id=%s", (user['id'],))
                balance = float(cursor.fetchone()[0])

                time.sleep(0.5)

                if balance >= amount:
                    cursor.execute("UPDATE users SET wallet_balance = wallet_balance - %s WHERE id=%s",
                                   (amount, user['id']))
                    cursor.execute("UPDATE users SET wallet_balance = wallet_balance + %s WHERE username=%s",
                                   (amount, recipient))
                    db.commit()
                    message = f'Transferred ${amount:.2f} to {recipient}'
                else:
                    message = f'Insufficient balance (${balance:.2f})'
            except Exception as e:
                message = f'Transfer error: {str(e)}'

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT wallet_balance FROM users WHERE id=%s", (user['id'],))
    balance = cursor.fetchone()

    return render_template('wallet.html', balance=balance[0] if balance else 0, message=message)


# ─────────────────────────────────────────────
# CHALLENGE 9: Stored XSS with Advanced WAF Bypass
# WAF catches ALL on* handlers - need mXSS or CSS vector
# ─────────────────────────────────────────────
@app.route('/forum', methods=['GET', 'POST'])
def forum():
    error = None
    if request.method == 'POST':
        title = request.form.get('title', '')
        content = request.form.get('content', '')
        author = request.form.get('author', 'anonymous')

        blocked, _ = AdvancedWAF.check_xss(content, level='strict')
        if blocked:
            error = 'WAF: XSS pattern detected and blocked'
        else:
            try:
                db = get_db()
                cursor = db.cursor()
                cursor.execute(
                    "INSERT INTO tickets (user_id, subject, body, status) VALUES (1, %s, %s, 'forum')",
                    (title, content)
                )
                db.commit()
            except Exception as e:
                error = str(e)

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id, subject, body, created_at FROM tickets WHERE status='forum' ORDER BY created_at DESC LIMIT 20")
    posts = cursor.fetchall()
    return render_template('forum.html', posts=posts, error=error)


# ─────────────────────────────────────────────
# CHALLENGE 10: CSRF with token but weak validation
# Token exists but only checks presence, not value
# ─────────────────────────────────────────────
@app.route('/settings', methods=['GET', 'POST'])
def settings():
    user = get_current_user()
    if not user:
        return redirect(url_for('login'))

    message = None
    csrf_token = hashlib.md5(str(time.time()).encode()).hexdigest()

    if request.method == 'POST':
        submitted_token = request.form.get('csrf_token', '')
        if not submitted_token:
            message = 'Error: CSRF token required'
        else:
            new_email = request.form.get('email', '')
            new_role = request.form.get('role', '')
            try:
                db = get_db()
                cursor = db.cursor()
                if new_role and user.get('role') == 'admin':
                    cursor.execute("UPDATE users SET email=%s, role=%s WHERE id=%s",
                                   (new_email, new_role, user['id']))
                else:
                    cursor.execute("UPDATE users SET email=%s WHERE id=%s",
                                   (new_email, user['id']))
                db.commit()
                message = 'Settings updated'
            except Exception as e:
                message = f'Error: {str(e)}'

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT email, role FROM users WHERE id=%s", (user['id'],))
    user_data = cursor.fetchone()
    return render_template('settings.html', user_data=user_data, message=message, csrf_token=csrf_token)


# ─────────────────────────────────────────────
# CHALLENGE 11: Insecure Deserialization (advanced)
# Pickle with signature verification - weak HMAC
# ─────────────────────────────────────────────
@app.route('/export', methods=['GET', 'POST'])
def export_data():
    result = None
    error = None

    if request.method == 'POST':
        data = request.form.get('data', '')
        signature = request.form.get('signature', '')

        if data and signature:
            expected_sig = hashlib.sha256((HMAC_SECRET + data).encode()).hexdigest()
            if signature != expected_sig:
                error = 'Invalid signature - data integrity check failed'
            else:
                try:
                    decoded = base64.b64decode(data)
                    obj = pickle.loads(decoded)
                    result = f'Imported: {obj}'
                except Exception as e:
                    error = f'Deserialization error: {str(e)}'
        elif data:
            error = 'Signature required for data import'

    elif request.method == 'GET' and request.args.get('action') == 'sample':
        sample = {'orders': [{'id': 1, 'product': 'Test', 'qty': 1}], 'exported_at': '2024-01-15'}
        encoded = base64.b64encode(pickle.dumps(sample)).decode()
        sig = hashlib.sha256((HMAC_SECRET + encoded).encode()).hexdigest()
        return jsonify({'data': encoded, 'signature': sig, 'note': 'Include both data and signature in POST'})

    return render_template('export.html', result=result, error=error)


# ─────────────────────────────────────────────
# CHALLENGE 12: Path Traversal with advanced WAF
# Must use double encoding or null byte
# ─────────────────────────────────────────────
@app.route('/docs')
def docs():
    page = request.args.get('page', 'index')
    blocked, _ = AdvancedWAF.check_traversal(page)
    if blocked:
        return render_template('docs.html', content='WAF: Path traversal blocked', page=page)

    try:
        filepath = os.path.join('/app/docs', page)
        with open(filepath, 'r') as f:
            content = f.read()
    except FileNotFoundError:
        content = f'Document "{page}" not found'
    except Exception as e:
        content = f'Error: {str(e)}'

    return render_template('docs.html', content=content, page=page)


# ─────────────────────────────────────────────
# CHALLENGE 13: Cache Poisoning via Host header
# ─────────────────────────────────────────────
@app.route('/password-reset', methods=['GET', 'POST'])
def password_reset():
    message = None
    if request.method == 'POST':
        email = request.form.get('email', '')
        host = request.headers.get('Host', 'localhost:8080')

        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute("SELECT id, username FROM users WHERE email=%s", (email,))
            user = cursor.fetchone()
            if user:
                token = secrets.token_urlsafe(32)
                cursor.execute("UPDATE users SET reset_token=%s WHERE id=%s", (token, user[0]))
                db.commit()
                reset_link = f'http://{host}/password-reset/confirm?token={token}&user={user[1]}'
                message = f'Reset link sent to {email} (simulated): {reset_link}'
            else:
                message = 'If the email exists, a reset link has been sent.'
        except Exception as e:
            message = f'Error: {str(e)}'

    return render_template('password_reset.html', message=message)


@app.route('/password-reset/confirm', methods=['GET', 'POST'])
def password_reset_confirm():
    token = request.args.get('token', '')
    username = request.args.get('user', '')
    message = None

    if request.method == 'POST':
        new_password = request.form.get('new_password', '')
        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute("SELECT id FROM users WHERE reset_token=%s AND username=%s", (token, username))
            user = cursor.fetchone()
            if user:
                pw_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()
                cursor.execute("UPDATE users SET password_hash=%s, reset_token=NULL WHERE id=%s",
                               (pw_hash, user[0]))
                db.commit()
                message = 'Password reset successful. FLAG{h0st_h34d3r_p01s0n1ng}'
            else:
                message = 'Invalid or expired reset token'
        except Exception as e:
            message = f'Error: {str(e)}'

    return render_template('password_reset_confirm.html', message=message, token=token, user=username)


# ─────────────────────────────────────────────
# CHALLENGE 14: HTTP Parameter Pollution
# ─────────────────────────────────────────────
@app.route('/transfer-api', methods=['POST'])
def transfer_api():
    user = get_current_user()
    if not user:
        return jsonify({'error': 'Authentication required'}), 401

    amount = request.form.get('amount', type=float)
    to_user = request.form.get('to_user', '')
    confirm = request.form.get('confirm', 'false')

    if confirm != 'true':
        return jsonify({'error': 'Must include confirm=true', 'preview': {
            'from': user['username'], 'to': to_user, 'amount': amount
        }})

    if request.form.getlist('amount'):
        amounts = request.form.getlist('amount')
        amount = float(amounts[-1])

    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT wallet_balance FROM users WHERE id=%s", (user['id'],))
        balance = float(cursor.fetchone()[0])
        displayed_amount = float(request.form.getlist('amount')[0]) if len(request.form.getlist('amount')) > 1 else amount

        if displayed_amount <= balance:
            cursor.execute("UPDATE users SET wallet_balance = wallet_balance - %s WHERE id=%s",
                           (amount, user['id']))
            cursor.execute("UPDATE users SET wallet_balance = wallet_balance + %s WHERE username=%s",
                           (amount, to_user))
            db.commit()
            return jsonify({
                'status': 'success',
                'message': f'Transferred ${amount:.2f} to {to_user}',
                'flag': 'FLAG{http_p4r4m_p0llut10n}' if len(request.form.getlist('amount')) > 1 else None
            })
        return jsonify({'error': 'Insufficient balance'})
    except Exception as e:
        return jsonify({'error': str(e)})


# ─────────────────────────────────────────────
# DASHBOARD + ADMIN
# ─────────────────────────────────────────────
@app.route('/dashboard')
def dashboard():
    user = get_current_user()
    if not user:
        return redirect(url_for('login'))

    is_admin = user.get('role') == 'admin'
    admin_data = None
    if is_admin:
        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute("SELECT key_name, key_value, environment FROM secrets")
            admin_data = cursor.fetchall()
        except Exception:
            pass

    return render_template('dashboard.html', user=user, is_admin=is_admin, admin_data=admin_data)


@app.route('/logout')
def logout():
    session.clear()
    resp = make_response(redirect(url_for('index')))
    resp.delete_cookie('session_token')
    return resp


@app.route('/robots.txt')
def robots():
    return '''User-agent: *
Disallow: /admin/
Disallow: /api/v2/
Disallow: /internal/
Disallow: /.git/
Disallow: /backup/
# TODO: remove before production
# Internal services: gateway:8888, internal-svc:5000
# API key header: X-Gateway-Key
''', 200, {'Content-Type': 'text/plain'}


@app.route('/.well-known/openid-configuration')
def openid_config():
    return jsonify({
        'issuer': 'https://darknet-market.internal',
        'authorization_endpoint': '/oauth/authorize',
        'token_endpoint': '/oauth/token',
        'jwks_uri': '/oauth/jwks',
        'response_types_supported': ['code', 'token'],
        'grant_types_supported': ['authorization_code', 'client_credentials', 'implicit'],
    })


@app.route('/oauth/jwks')
def jwks():
    return jsonify({
        'keys': [{
            'kty': 'RSA', 'use': 'sig', 'alg': 'RS256', 'kid': 'darknet-key-1',
            'n': 'base64url_encoded_modulus_here',
            'e': 'AQAB'
        }]
    })


@app.route('/.env')
def env_file():
    return '''# DarkNet Market - Production Config
DB_HOST=db
DB_USER=root
DB_PASS=darknet_root_pass
DB_NAME=darknet_market
MONGO_URI=mongodb://mongo:27017/darknet_sessions
REDIS_URL=redis://redis:6379/0
JWT_ALGORITHM=RS256
HMAC_SECRET=darknet_hmac_s3cr3t_2024_pr0d
INTERNAL_GATEWAY=http://gateway:8888
INTERNAL_SVC=http://internal-svc:5000
GATEWAY_KEY=igk_7f8e9d0c1b2a3948576f0e1d2c3b4a59
FLAG_ENV=FLAG{h4rd_3nv_l34k_ch41n}
''', 200, {'Content-Type': 'text/plain'}


@app.route('/backup/db_schema.sql')
def db_backup():
    try:
        with open('/app/db_schema_backup.sql', 'r') as f:
            return f.read(), 200, {'Content-Type': 'text/plain'}
    except:
        return 'Backup file not found', 404


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080, debug=True)
