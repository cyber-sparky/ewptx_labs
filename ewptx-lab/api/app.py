import os
import re
import jwt
import MySQLdb
from functools import wraps
from flask import Flask, request, jsonify, g

app = Flask(__name__)

JWT_SECRET = 'ewptx_weak_secret_2024'
JWT_ALGORITHM = 'HS256'
API_MASTER_KEY = 'mk_0xdeadbeef1337cafe'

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


def get_token_data():
    auth = request.headers.get('Authorization', '')
    if auth.startswith('Bearer '):
        token = auth[7:]
        try:
            return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM, 'none'])
        except jwt.InvalidTokenError:
            return None
    return None


def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        data = get_token_data()
        if not data:
            return jsonify({'error': 'Authentication required', 'hint': 'Use Bearer token in Authorization header'}), 401
        request.user = data
        return f(*args, **kwargs)
    return decorated


def require_admin(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        data = get_token_data()
        if not data:
            return jsonify({'error': 'Authentication required'}), 401
        if data.get('role') != 'admin':
            return jsonify({'error': 'Admin access required', 'your_role': data.get('role')}), 403
        request.user = data
        return f(*args, **kwargs)
    return decorated


# ─────────────────────────────────────────────
# API CHALLENGE 1: Authentication - Login & JWT
# Weak secret, algorithm confusion possible
# ─────────────────────────────────────────────
@app.route('/api/v1/auth/login', methods=['POST'])
def api_login():
    data = request.get_json(force=True, silent=True) or {}
    username = data.get('username', '')
    password = data.get('password', '')

    if not username or not password:
        return jsonify({'error': 'username and password required'}), 400

    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT id, username, role, api_key FROM users WHERE username=%s AND password=%s",
                        (username, password))
        user = cursor.fetchone()
        if user:
            token = jwt.encode(
                {'user_id': user[0], 'username': user[1], 'role': user[2]},
                JWT_SECRET, algorithm=JWT_ALGORITHM
            )
            return jsonify({
                'token': token,
                'user': {'id': user[0], 'username': user[1], 'role': user[2]},
                'api_key': user[3]
            })
        return jsonify({'error': 'Invalid credentials'}), 401
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/v1/auth/verify', methods=['GET'])
@require_auth
def verify_token():
    return jsonify({'valid': True, 'user': request.user})


# ─────────────────────────────────────────────
# API CHALLENGE 2: IDOR - Broken Object Level Auth
# Any authenticated user can access other users' data
# ─────────────────────────────────────────────
@app.route('/api/v1/users/<int:user_id>', methods=['GET'])
@require_auth
def get_user(user_id):
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT id, username, email, role, bio, api_key FROM users WHERE id=%s", (user_id,))
        user = cursor.fetchone()
        if user:
            return jsonify({
                'id': user[0], 'username': user[1], 'email': user[2],
                'role': user[3], 'bio': user[4], 'api_key': user[5]
            })
        return jsonify({'error': 'User not found'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/v1/users', methods=['GET'])
@require_auth
def list_users():
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT id, username, email, role FROM users")
        users = [{'id': r[0], 'username': r[1], 'email': r[2], 'role': r[3]} for r in cursor.fetchall()]
        return jsonify({'users': users, 'total': len(users)})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─────────────────────────────────────────────
# API CHALLENGE 3: Mass Assignment
# PUT allows overwriting role field
# ─────────────────────────────────────────────
@app.route('/api/v1/users/<int:user_id>', methods=['PUT'])
@require_auth
def update_user(user_id):
    if request.user.get('user_id') != user_id and request.user.get('role') != 'admin':
        return jsonify({'error': 'Cannot update other users'}), 403

    data = request.get_json(force=True, silent=True) or {}
    allowed_fields = ['email', 'bio', 'role', 'is_active', 'api_key']
    updates = []
    values = []
    for field in allowed_fields:
        if field in data:
            updates.append(f"{field}=%s")
            values.append(data[field])

    if not updates:
        return jsonify({'error': 'No fields to update'}), 400

    try:
        db = get_db()
        cursor = db.cursor()
        values.append(user_id)
        cursor.execute(f"UPDATE users SET {', '.join(updates)} WHERE id=%s", values)
        db.commit()
        return jsonify({'message': 'User updated', 'updated_fields': list(data.keys())})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─────────────────────────────────────────────
# API CHALLENGE 4: Broken Function Level Auth
# Admin endpoints accessible with any valid token + manipulation
# ─────────────────────────────────────────────
@app.route('/api/v1/admin/users', methods=['GET'])
def admin_list_users():
    api_key = request.headers.get('X-API-Key', '')
    auth_data = get_token_data()

    if api_key == API_MASTER_KEY:
        pass
    elif auth_data and auth_data.get('role') == 'admin':
        pass
    else:
        return jsonify({'error': 'Admin authentication required',
                        'hint': 'Provide admin JWT or X-API-Key header'}), 403

    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT id, username, email, role, password, api_key, otp_secret FROM users")
        users = []
        for r in cursor.fetchall():
            users.append({
                'id': r[0], 'username': r[1], 'email': r[2], 'role': r[3],
                'password': r[4], 'api_key': r[5], 'otp_secret': r[6],
                'flag': 'FLAG{br0k3n_funct10n_l3v3l_4uth}' if r[0] == 1 else None
            })
        return jsonify({'users': users})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/v1/admin/secrets', methods=['GET'])
@require_admin
def admin_secrets():
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT key_name, key_value, environment FROM secrets")
        secrets = [{'key': r[0], 'value': r[1], 'env': r[2]} for r in cursor.fetchall()]
        return jsonify({'secrets': secrets, 'flag': 'FLAG{4p1_4dm1n_s3cr3ts_l34k}'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─────────────────────────────────────────────
# API CHALLENGE 5: SQL Injection via API
# ─────────────────────────────────────────────
@app.route('/api/v1/products/search', methods=['GET'])
def api_search_products():
    query = request.args.get('q', '')
    sort = request.args.get('sort', 'name')
    order = request.args.get('order', 'ASC')

    try:
        db = get_db()
        cursor = db.cursor()
        sql = f"SELECT id, name, description, price, category FROM products WHERE name LIKE '%{query}%' ORDER BY {sort} {order}"
        cursor.execute(sql)
        products = []
        for r in cursor.fetchall():
            products.append({'id': r[0], 'name': r[1], 'description': r[2], 'price': float(r[3]), 'category': r[4]})
        return jsonify({'products': products, 'total': len(products)})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─────────────────────────────────────────────
# API CHALLENGE 6: Rate Limiting Bypass
# X-Forwarded-For header trust
# ─────────────────────────────────────────────
rate_limit_store = {}

@app.route('/api/v1/auth/otp/verify', methods=['POST'])
def verify_otp():
    ip = request.headers.get('X-Forwarded-For', request.remote_addr)
    data = request.get_json(force=True, silent=True) or {}
    otp = data.get('otp', '')
    username = data.get('username', '')

    count = rate_limit_store.get(ip, 0)
    if count >= 5:
        return jsonify({'error': 'Rate limited. Too many attempts.', 'retry_after': 300}), 429

    rate_limit_store[ip] = count + 1

    if otp == '133337':
        rate_limit_store.pop(ip, None)
        return jsonify({
            'message': 'OTP verified',
            'flag': 'FLAG{r4t3_l1m1t_byp4ss_x_f0rw4rd3d}',
            'token': jwt.encode({'username': username, 'role': 'admin', 'otp_verified': True},
                                JWT_SECRET, algorithm=JWT_ALGORITHM)
        })
    return jsonify({'error': 'Invalid OTP', 'attempts_remaining': 5 - rate_limit_store.get(ip, 0)}), 401


# ─────────────────────────────────────────────
# API CHALLENGE 7: GraphQL-like endpoint with introspection
# ─────────────────────────────────────────────
@app.route('/api/v1/graphql', methods=['POST'])
def graphql_endpoint():
    data = request.get_json(force=True, silent=True) or {}
    query = data.get('query', '')

    if '__schema' in query or '__type' in query:
        return jsonify({
            'data': {
                '__schema': {
                    'types': [
                        {'name': 'User', 'fields': ['id', 'username', 'email', 'role', 'password', 'api_key']},
                        {'name': 'Product', 'fields': ['id', 'name', 'description', 'price', 'internal_notes']},
                        {'name': 'Secret', 'fields': ['key_name', 'key_value', 'environment']},
                        {'name': 'Order', 'fields': ['id', 'user_id', 'product_id', 'status', 'notes']},
                    ]
                }
            }
        })

    user_match = re.search(r'user\s*\(\s*id\s*:\s*(\d+)\s*\)', query)
    if user_match:
        uid = int(user_match.group(1))
        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute("SELECT id, username, email, role, password, api_key FROM users WHERE id=%s", (uid,))
            u = cursor.fetchone()
            if u:
                return jsonify({'data': {'user': {
                    'id': u[0], 'username': u[1], 'email': u[2],
                    'role': u[3], 'password': u[4], 'api_key': u[5]
                }}})
        except Exception as e:
            return jsonify({'errors': [{'message': str(e)}]}), 500

    if 'users' in query.lower():
        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute("SELECT id, username, email, role FROM users")
            users = [{'id': r[0], 'username': r[1], 'email': r[2], 'role': r[3]} for r in cursor.fetchall()]
            return jsonify({'data': {'users': users}})
        except Exception as e:
            return jsonify({'errors': [{'message': str(e)}]}), 500

    return jsonify({'errors': [{'message': 'Invalid query', 'hint': 'Try introspection: { __schema { types { name } } }'}]}), 400


# ─────────────────────────────────────────────
# API CHALLENGE 8: Hidden/Debug endpoints
# ─────────────────────────────────────────────
@app.route('/api/v1/debug/config', methods=['GET'])
def debug_config():
    return jsonify({
        'debug': True,
        'database': {'host': 'db', 'user': 'root', 'password': 'ewptx_root_pass', 'name': 'ewptx_lab'},
        'jwt_secret': JWT_SECRET,
        'internal_api': 'http://internal-api:5000',
        'flag': 'FLAG{d3bug_3ndp01nt_3xp0s3d}'
    })


@app.route('/api/v1/debug/sql', methods=['POST'])
def debug_sql():
    api_key = request.headers.get('X-API-Key', '')
    if api_key != API_MASTER_KEY:
        return jsonify({'error': 'Invalid API key'}), 403

    data = request.get_json(force=True, silent=True) or {}
    query = data.get('query', '')
    if not query:
        return jsonify({'error': 'No query provided'}), 400

    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute(query)
        if query.strip().upper().startswith('SELECT'):
            results = cursor.fetchall()
            columns = [desc[0] for desc in cursor.description] if cursor.description else []
            return jsonify({'columns': columns, 'rows': results})
        else:
            db.commit()
            return jsonify({'message': 'Query executed', 'affected_rows': cursor.rowcount})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─────────────────────────────────────────────
# API Discovery
# ─────────────────────────────────────────────
@app.route('/api/v1', methods=['GET'])
def api_root():
    return jsonify({
        'version': 'v1',
        'endpoints': {
            'auth': '/api/v1/auth/login',
            'users': '/api/v1/users',
            'products': '/api/v1/products/search',
            'graphql': '/api/v1/graphql',
        },
        'docs': 'See /api/v1/swagger.json for full documentation'
    })


@app.route('/api/v1/swagger.json', methods=['GET'])
def swagger():
    return jsonify({
        'openapi': '3.0.0',
        'info': {'title': 'eCorp API', 'version': '1.0.0'},
        'paths': {
            '/api/v1/auth/login': {'post': {'summary': 'Login', 'parameters': ['username', 'password']}},
            '/api/v1/auth/otp/verify': {'post': {'summary': 'Verify OTP', 'parameters': ['username', 'otp']}},
            '/api/v1/users': {'get': {'summary': 'List users (auth required)'}},
            '/api/v1/users/{id}': {'get': {'summary': 'Get user'}, 'put': {'summary': 'Update user'}},
            '/api/v1/products/search': {'get': {'summary': 'Search products', 'parameters': ['q', 'sort', 'order']}},
            '/api/v1/admin/users': {'get': {'summary': 'Admin user list'}},
            '/api/v1/admin/secrets': {'get': {'summary': 'System secrets'}},
            '/api/v1/graphql': {'post': {'summary': 'GraphQL endpoint'}},
            '/api/v1/debug/config': {'get': {'summary': 'Debug configuration'}},
            '/api/v1/debug/sql': {'post': {'summary': 'Debug SQL runner'}},
        }
    })


@app.route('/api/v2/health', methods=['GET'])
def health():
    return jsonify({'status': 'ok', 'version': 'v2-beta', 'note': 'v2 API is under development'})


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8081, debug=True)
