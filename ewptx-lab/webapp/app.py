import os
import pickle
import base64
import hashlib
import urllib.request
import xml.etree.ElementTree as ET

import jwt
import MySQLdb
from lxml import etree
from flask import (
    Flask, request, render_template, render_template_string,
    redirect, url_for, session, jsonify, make_response, g
)
from jinja2 import Environment, BaseLoader
from waf import SimpleWAF

app = Flask(__name__)
app.secret_key = 'ewptx_flask_secret_key_2024'

JWT_SECRET = 'ewptx_weak_secret_2024'
JWT_ALGORITHM = 'HS256'

DB_CONFIG = {
    'host': os.environ.get('DB_HOST', 'db'),
    'user': os.environ.get('DB_USER', 'root'),
    'passwd': os.environ.get('DB_PASS', 'ewptx_root_pass'),
    'db': os.environ.get('DB_NAME', 'ewptx_lab'),
    'charset': 'utf8',
}


def get_db():
    if 'db' not in g:
        g.db = MySQLdb.connect(**DB_CONFIG)
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop('db', None)
    if db is not None:
        db.close()


# ─────────────────────────────────────────────
# CHALLENGE 1: SQL Injection - Login Bypass
# WAF: basic keyword filter (bypassable with case mixing)
# ─────────────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html', user=session.get('user'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')

        blocked, clean_user = SimpleWAF.check_sqli(username)
        if blocked:
            error = 'WAF: Suspicious input detected in username'
            return render_template('login.html', error=error)

        blocked, clean_pass = SimpleWAF.check_sqli(password)
        if blocked:
            error = 'WAF: Suspicious input detected in password'
            return render_template('login.html', error=error)

        try:
            db = get_db()
            cursor = db.cursor()
            query = f"SELECT id, username, role FROM users WHERE username='{clean_user}' AND password='{clean_pass}'"
            cursor.execute(query)
            user = cursor.fetchone()
            if user:
                session['user'] = {
                    'id': user[0], 'username': user[1], 'role': user[2]
                }
                token = jwt.encode(
                    {'user_id': user[0], 'username': user[1], 'role': user[2]},
                    JWT_SECRET, algorithm=JWT_ALGORITHM
                )
                resp = make_response(redirect(url_for('dashboard')))
                resp.set_cookie('auth_token', token)
                return resp
            else:
                error = 'Invalid credentials'
        except Exception as e:
            error = f'Database error: {str(e)}'

    return render_template('login.html', error=error)


# ─────────────────────────────────────────────
# CHALLENGE 2: SQL Injection - Search with WAF bypass
# WAF: strict filter (bypassable with inline comments)
# Error-based and blind SQLi possible
# ─────────────────────────────────────────────
@app.route('/search')
def search():
    query = request.args.get('q', '')
    results = []
    error = None

    if query:
        blocked, clean_q = SimpleWAF.check_sqli_strict(query)
        if blocked:
            error = 'WAF: Blocked - potential SQL injection detected'
            return render_template('search.html', query=query, results=[], error=error)

        try:
            db = get_db()
            cursor = db.cursor()
            sql = f"SELECT id, name, description, price, category FROM products WHERE name LIKE '%{clean_q}%' OR description LIKE '%{clean_q}%'"
            cursor.execute(sql)
            results = cursor.fetchall()
        except Exception as e:
            error = f'Error: {str(e)}'

    return render_template('search.html', query=query, results=results, error=error)


# ─────────────────────────────────────────────
# CHALLENGE 3: Second-Order SQL Injection
# Stored payload triggers on profile view
# ─────────────────────────────────────────────
@app.route('/register', methods=['GET', 'POST'])
def register():
    error = None
    success = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        email = request.form.get('email', '')
        bio = request.form.get('bio', '')

        if not username or not password:
            error = 'Username and password required'
        else:
            try:
                db = get_db()
                cursor = db.cursor()
                cursor.execute(
                    "INSERT INTO users (username, password, email, bio, role) VALUES (%s, %s, %s, %s, 'user')",
                    (username, password, email, bio)
                )
                db.commit()
                success = f'Account created! You can now login as {username}'
            except Exception as e:
                error = f'Registration failed: {str(e)}'

    return render_template('register.html', error=error, success=success)


@app.route('/profile/<username>')
def profile(username):
    """Second-order SQLi: username from DB used unsafely in another query."""
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT id, username, email, bio, role FROM users WHERE username=%s", (username,))
        user = cursor.fetchone()
        if not user:
            return render_template('profile.html', error='User not found')

        stored_username = user[1]
        order_query = f"SELECT o.id, p.name, o.status FROM orders o JOIN products p ON o.product_id=p.id WHERE o.user_id=(SELECT id FROM users WHERE username='{stored_username}')"
        cursor.execute(order_query)
        orders = cursor.fetchall()

        return render_template('profile.html', user=user, orders=orders)
    except Exception as e:
        return render_template('profile.html', error=f'Error: {str(e)}')


# ─────────────────────────────────────────────
# CHALLENGE 4: Stored XSS with WAF bypass
# ─────────────────────────────────────────────
@app.route('/comments', methods=['GET', 'POST'])
def comments():
    error = None
    if request.method == 'POST':
        content = request.form.get('content', '')
        author = request.form.get('author', '')
        product_id = request.form.get('product_id', '1')

        blocked, cleaned = SimpleWAF.check_xss_strict(content)
        if blocked:
            error = 'WAF: XSS pattern detected'
        else:
            try:
                db = get_db()
                cursor = db.cursor()
                cursor.execute(
                    "INSERT INTO comments (content, author_name, product_id) VALUES (%s, %s, %s)",
                    (cleaned or content, author, product_id)
                )
                db.commit()
            except Exception as e:
                error = str(e)

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id, content, author_name, created_at FROM comments ORDER BY created_at DESC")
    all_comments = cursor.fetchall()
    return render_template('comments.html', comments=all_comments, error=error)


# ─────────────────────────────────────────────
# CHALLENGE 5: Reflected XSS with WAF bypass
# ─────────────────────────────────────────────
@app.route('/error')
def error_page():
    msg = request.args.get('msg', 'Unknown error')
    blocked, _ = SimpleWAF.check_xss(msg)
    if blocked:
        return f'''<html><body><h1>Error</h1><p>WAF: Blocked suspicious input</p></body></html>'''
    return f'''<html><body><h1>Error</h1><p>Error details: {msg}</p><a href="/">Go back</a></body></html>'''


# ─────────────────────────────────────────────
# CHALLENGE 6: Server-Side Template Injection (SSTI)
# Jinja2 template injection in feedback
# ─────────────────────────────────────────────
@app.route('/feedback', methods=['GET', 'POST'])
def feedback():
    result = None
    if request.method == 'POST':
        name = request.form.get('name', '')
        message = request.form.get('message', '')
        template_str = f'''
        <div class="card mt-3">
            <div class="card-body">
                <h5>Thank you, {name}!</h5>
                <p>Your feedback has been received:</p>
                <blockquote class="blockquote"><p>{message}</p></blockquote>
            </div>
        </div>
        '''
        try:
            env = Environment(loader=BaseLoader())
            result = env.from_string(template_str).render()
        except Exception as e:
            result = f'<div class="alert alert-danger">Template error: {str(e)}</div>'

    return render_template('feedback.html', result=result)


# ─────────────────────────────────────────────
# CHALLENGE 7: XXE - XML External Entity Injection
# ─────────────────────────────────────────────
@app.route('/import', methods=['GET', 'POST'])
def import_data():
    result = None
    error = None
    if request.method == 'POST':
        xml_data = request.form.get('xml_data', '')
        if not xml_data:
            xml_file = request.files.get('xml_file')
            if xml_file:
                xml_data = xml_file.read().decode('utf-8')

        if xml_data:
            try:
                parser = etree.XMLParser(
                    resolve_entities=True,
                    dtd_validation=False,
                    load_dtd=True,
                    no_network=False
                )
                tree = etree.fromstring(xml_data.encode(), parser)
                items = []
                for item in tree.findall('.//item'):
                    name = item.findtext('name', 'N/A')
                    price = item.findtext('price', '0')
                    desc = item.findtext('description', '')
                    items.append({'name': name, 'price': price, 'description': desc})
                result = items
            except Exception as e:
                error = f'XML parsing error: {str(e)}'
        else:
            error = 'No XML data provided'

    return render_template('import_xml.html', result=result, error=error)


# ─────────────────────────────────────────────
# CHALLENGE 8: SSRF - Server-Side Request Forgery
# ─────────────────────────────────────────────
@app.route('/fetch', methods=['GET', 'POST'])
def fetch_url():
    result = None
    error = None
    if request.method == 'POST':
        url = request.form.get('url', '')

        blocked_keywords = ['127.0.0.1', 'localhost', '0.0.0.0']
        is_blocked = any(kw in url.lower() for kw in blocked_keywords)

        if is_blocked:
            error = 'WAF: Access to internal addresses is restricted'
        elif not url.startswith(('http://', 'https://')):
            error = 'URL must start with http:// or https://'
        else:
            try:
                req = urllib.request.Request(url, headers={'User-Agent': 'eCorp-Bot/1.0'})
                response = urllib.request.urlopen(req, timeout=5)
                result = response.read().decode('utf-8', errors='replace')[:5000]
            except Exception as e:
                error = f'Fetch error: {str(e)}'

    return render_template('fetch.html', result=result, error=error)


# ─────────────────────────────────────────────
# CHALLENGE 9: CSRF - No token on state-changing action
# ─────────────────────────────────────────────
@app.route('/settings', methods=['GET', 'POST'])
def settings():
    if 'user' not in session:
        return redirect(url_for('login'))

    message = None
    if request.method == 'POST':
        new_email = request.form.get('email', '')
        new_bio = request.form.get('bio', '')
        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute(
                "UPDATE users SET email=%s, bio=%s WHERE id=%s",
                (new_email, new_bio, session['user']['id'])
            )
            db.commit()
            message = 'Settings updated successfully!'
        except Exception as e:
            message = f'Error: {str(e)}'

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT email, bio FROM users WHERE id=%s", (session['user']['id'],))
    user_data = cursor.fetchone()
    return render_template('settings.html', user_data=user_data, message=message)


# ─────────────────────────────────────────────
# CHALLENGE 10: Insecure Deserialization (Python pickle)
# ─────────────────────────────────────────────
@app.route('/export', methods=['GET', 'POST'])
def export_data():
    result = None
    error = None
    if request.method == 'POST':
        data = request.form.get('data', '')
        if data:
            try:
                decoded = base64.b64decode(data)
                obj = pickle.loads(decoded)
                result = f'Imported data: {obj}'
            except Exception as e:
                error = f'Import error: {str(e)}'
    elif request.method == 'GET' and request.args.get('action') == 'sample':
        sample = {'products': ['Scanner', 'Handbook'], 'count': 2}
        encoded = base64.b64encode(pickle.dumps(sample)).decode()
        return jsonify({'sample_data': encoded})

    return render_template('export.html', result=result, error=error)


# ─────────────────────────────────────────────
# CHALLENGE 11: JWT Token Manipulation
# Weak secret + algorithm confusion
# ─────────────────────────────────────────────
@app.route('/dashboard')
def dashboard():
    token = request.cookies.get('auth_token')
    user_info = session.get('user')

    if token:
        try:
            decoded = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM, 'none'])
            user_info = decoded
        except jwt.InvalidTokenError:
            pass

    if not user_info:
        return redirect(url_for('login'))

    is_admin = user_info.get('role') == 'admin'
    admin_data = None
    if is_admin:
        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute("SELECT key_name, key_value, environment FROM secrets")
            admin_data = cursor.fetchall()
        except Exception:
            pass

    return render_template('dashboard.html', user=user_info, is_admin=is_admin, admin_data=admin_data)


# ─────────────────────────────────────────────
# CHALLENGE 12: LDAP Injection (simulated)
# ─────────────────────────────────────────────
@app.route('/directory', methods=['GET', 'POST'])
def directory():
    results = None
    error = None

    simulated_ldap = [
        {'cn': 'admin', 'mail': 'admin@ecorp-shop.com', 'department': 'IT', 'flag': 'FLAG{ld4p_1nj3ct10n_bypss}'},
        {'cn': 'john.doe', 'mail': 'john@ecorp-shop.com', 'department': 'Sales', 'flag': ''},
        {'cn': 'jane.smith', 'mail': 'jane@ecorp-shop.com', 'department': 'Marketing', 'flag': ''},
        {'cn': 'svc_backup', 'mail': 'backup@ecorp-shop.com', 'department': 'IT', 'flag': ''},
    ]

    if request.method == 'POST':
        username = request.form.get('username', '')
        filter_str = f"(cn={username})"
        results = []
        for entry in simulated_ldap:
            if username == '*' or username in entry['cn']:
                results.append(entry)
        if not results:
            error = f'No results for filter: {filter_str}'

    return render_template('directory.html', results=results, error=error)


# ─────────────────────────────────────────────
# CHALLENGE 13: Path Traversal / LFI
# ─────────────────────────────────────────────
@app.route('/docs')
def docs():
    page = request.args.get('page', 'welcome')
    blocked = ['../', '..\\', '%2e%2e', '%252e']
    is_blocked = any(b in page.lower() for b in blocked)

    if is_blocked:
        return render_template('docs.html', content='WAF: Path traversal detected', page=page)

    try:
        filepath = os.path.join('/app/docs', page)
        with open(filepath, 'r') as f:
            content = f.read()
    except FileNotFoundError:
        content = f'Document "{page}" not found.'
    except Exception as e:
        content = f'Error: {str(e)}'

    return render_template('docs.html', content=content, page=page)


@app.route('/logout')
def logout():
    session.clear()
    resp = make_response(redirect(url_for('index')))
    resp.delete_cookie('auth_token')
    return resp


@app.route('/robots.txt')
def robots():
    return '''User-agent: *
Disallow: /admin/
Disallow: /api/internal/
Disallow: /backup/
Disallow: /.git/
# Internal API: http://internal-api:5000/
# Admin token: ist_supersecrettoken123
''', 200, {'Content-Type': 'text/plain'}


@app.route('/.env')
def env_file():
    return '''# Production environment config
DB_HOST=db
DB_USER=root
DB_PASS=ewptx_root_pass
DB_NAME=ewptx_lab
JWT_SECRET=ewptx_weak_secret_2024
INTERNAL_API=http://internal-api:5000
ADMIN_API_KEY=mk_0xdeadbeef1337cafe
FLAG_ENV_LEAK=FLAG{3nv_f1l3_3xp0s3d}
''', 200, {'Content-Type': 'text/plain'}


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080, debug=True)
