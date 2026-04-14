import os
import re
import jwt
import time
import MySQLdb
from functools import wraps
from flask import Flask, request, jsonify, g
from pymongo import MongoClient

app = Flask(__name__)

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
SVC_MASTER_KEY = 'dkat_svc_MASTER_KEY_internal_do_not_expose_99'

DB_CONFIG = {
    'host': os.environ.get('DB_HOST', 'db'),
    'user': os.environ.get('DB_USER', 'root'),
    'passwd': os.environ.get('DB_PASS', 'darknet_root_pass'),
    'db': os.environ.get('DB_NAME', 'darknet_market'),
    'charset': 'utf8',
}

MONGO_URI = os.environ.get('MONGO_URI', 'mongodb://mongo:27017/darknet_sessions')
mongo_client = None
mongo_db = None


def get_mongo():
    global mongo_client, mongo_db
    if mongo_db is None:
        try:
            mongo_client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=3000)
            mongo_db = mongo_client.get_database()
        except Exception:
            pass
    return mongo_db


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
    try:
        return jwt.decode(token, RSA_PUBLIC_KEY, algorithms=['RS256', 'HS256'])
    except jwt.InvalidTokenError:
        return None


def get_auth_user():
    auth = request.headers.get('Authorization', '')
    if auth.startswith('Bearer '):
        return verify_jwt(auth[7:])

    api_token = request.headers.get('X-API-Token', '')
    if api_token:
        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute("SELECT u.id, u.username, u.role FROM users u WHERE u.api_token=%s", (api_token,))
            user = cursor.fetchone()
            if user:
                return {'user_id': user[0], 'username': user[1], 'role': user[2]}
        except Exception:
            pass
    return None


def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_auth_user()
        if not user:
            return jsonify({'error': 'Authentication required', 'methods': ['Bearer JWT', 'X-API-Token header']}), 401
        request.user = user
        return f(*args, **kwargs)
    return decorated


# ─────────────────────────────────────────────
# API CHALLENGE 1: NoSQL Injection (MongoDB)
# Query operators injected via JSON body
# ─────────────────────────────────────────────
@app.route('/api/v2/auth/login', methods=['POST'])
def api_login():
    data = request.get_json(force=True, silent=True) or {}
    username = data.get('username', '')
    password = data.get('password', '')

    mdb = get_mongo()
    if mdb:
        query = {'username': username}
        profile = mdb.user_profiles.find_one(query)

    if username == 'darkadmin' and password == 'admin2024!':
        token = jwt.encode({'user_id': 1, 'username': 'darkadmin', 'role': 'admin'}, HMAC_SECRET, algorithm='HS256')
        return jsonify({'token': token, 'user': {'id': 1, 'username': 'darkadmin', 'role': 'admin'}})
    elif username == 'vendor_x' and password == 'vendorpass':
        token = jwt.encode({'user_id': 2, 'username': 'vendor_x', 'role': 'vendor'}, HMAC_SECRET, algorithm='HS256')
        return jsonify({'token': token, 'user': {'id': 2, 'username': 'vendor_x', 'role': 'vendor'}})
    elif username == 'buyer_bob' and password == 'buyerbob123':
        token = jwt.encode({'user_id': 3, 'username': 'buyer_bob', 'role': 'buyer'}, HMAC_SECRET, algorithm='HS256')
        return jsonify({'token': token, 'user': {'id': 3, 'username': 'buyer_bob', 'role': 'buyer'}})

    return jsonify({'error': 'Invalid credentials'}), 401


# ─────────────────────────────────────────────
# API CHALLENGE 2: NoSQL Injection in profile search
# MongoDB operator injection ($gt, $ne, $regex, $where)
# ─────────────────────────────────────────────
@app.route('/api/v2/profiles/search', methods=['POST'])
def search_profiles():
    data = request.get_json(force=True, silent=True) or {}
    mdb = get_mongo()
    if not mdb:
        return jsonify({'error': 'Database unavailable'}), 503

    query = {}
    if 'username' in data:
        query['username'] = data['username']
    if 'user_id' in data:
        query['user_id'] = data['user_id']

    try:
        results = list(mdb.user_profiles.find(query, {'_id': 0}))
        return jsonify({'profiles': results, 'count': len(results)})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─────────────────────────────────────────────
# API CHALLENGE 3: NoSQL Injection in messages
# ─────────────────────────────────────────────
@app.route('/api/v2/messages', methods=['POST'])
def get_messages():
    user = get_auth_user()
    data = request.get_json(force=True, silent=True) or {}
    mdb = get_mongo()
    if not mdb:
        return jsonify({'error': 'Database unavailable'}), 503

    query = {}
    if 'to_user' in data:
        query['to_user'] = data['to_user']
    if 'from_user' in data:
        query['from_user'] = data['from_user']
    if 'subject' in data:
        query['subject'] = data['subject']

    try:
        results = list(mdb.messages.find(query, {'_id': 0}))
        return jsonify({'messages': results, 'count': len(results)})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─────────────────────────────────────────────
# API CHALLENGE 4: IDOR with UUID-like refs
# Order details leak shipping/payment info
# ─────────────────────────────────────────────
@app.route('/api/v2/orders/<int:order_id>', methods=['GET'])
@require_auth
def get_order(order_id):
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("""SELECT o.id, o.buyer_id, o.product_id, o.quantity, o.total_price,
                          o.status, o.shipping_info, o.payment_ref, o.notes, p.name
                          FROM orders o JOIN products p ON o.product_id=p.id WHERE o.id=%s""", (order_id,))
        order = cursor.fetchone()
        if order:
            return jsonify({
                'id': order[0], 'buyer_id': order[1], 'product_id': order[2],
                'quantity': order[3], 'total_price': float(order[4]),
                'status': order[5], 'shipping_info': order[6],
                'payment_ref': order[7], 'notes': order[8], 'product_name': order[9]
            })
        return jsonify({'error': 'Order not found'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─────────────────────────────────────────────
# API CHALLENGE 5: Mass Assignment + Privilege Escalation
# ─────────────────────────────────────────────
@app.route('/api/v2/users/<int:user_id>', methods=['PATCH'])
@require_auth
def patch_user(user_id):
    if request.user.get('user_id') != user_id:
        return jsonify({'error': 'Cannot modify other users'}), 403

    data = request.get_json(force=True, silent=True) or {}
    allowed = ['email', 'bio']
    all_fields = ['email', 'bio', 'role', 'wallet_balance', 'is_verified', 'api_token']

    updates = []
    values = []
    for field in all_fields:
        if field in data:
            updates.append(f"{field}=%s")
            values.append(data[field])

    if not updates:
        return jsonify({'error': 'No fields provided', 'allowed_fields': allowed}), 400

    try:
        db = get_db()
        cursor = db.cursor()
        values.append(user_id)
        cursor.execute(f"UPDATE users SET {', '.join(updates)} WHERE id=%s", values)
        db.commit()
        return jsonify({
            'message': 'User updated',
            'updated_fields': [f for f in all_fields if f in data],
            'flag': 'FLAG{m4ss_4ss1gnm3nt_pr1v3sc}' if 'role' in data and data['role'] == 'admin' else None
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─────────────────────────────────────────────
# API CHALLENGE 6: SQL Injection in API (filter param)
# WHERE clause injection via JSON filter
# ─────────────────────────────────────────────
@app.route('/api/v2/products', methods=['GET'])
def api_products():
    category = request.args.get('category', '')
    min_price = request.args.get('min_price', '0')
    max_price = request.args.get('max_price', '999999')
    custom_filter = request.args.get('filter', '')

    try:
        db = get_db()
        cursor = db.cursor()
        sql = "SELECT id, name, description, price, category, metadata_json FROM products WHERE hidden=0"

        if category:
            sql += f" AND category='{category}'"
        sql += f" AND price >= {min_price} AND price <= {max_price}"
        if custom_filter:
            sql += f" AND ({custom_filter})"

        cursor.execute(sql)
        products = []
        for r in cursor.fetchall():
            products.append({
                'id': r[0], 'name': r[1], 'description': r[2],
                'price': float(r[3]), 'category': r[4], 'metadata': r[5]
            })
        return jsonify({'products': products})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─────────────────────────────────────────────
# API CHALLENGE 7: GraphQL with Nested Query Abuse
# ─────────────────────────────────────────────
@app.route('/api/v2/graphql', methods=['POST'])
def graphql():
    data = request.get_json(force=True, silent=True) or {}
    query = data.get('query', '')
    variables = data.get('variables', {})

    if '__schema' in query or '__type' in query or 'introspection' in query.lower():
        return jsonify({
            'data': {
                '__schema': {
                    'types': [
                        {'name': 'User', 'fields': ['id', 'username', 'email', 'role', 'password_hash', 'api_token', 'wallet_balance', 'totp_secret']},
                        {'name': 'Product', 'fields': ['id', 'name', 'description', 'price', 'category', 'hidden', 'metadata_json', 'seller_id']},
                        {'name': 'Order', 'fields': ['id', 'buyer_id', 'product_id', 'total_price', 'status', 'shipping_info', 'payment_ref']},
                        {'name': 'Secret', 'fields': ['key_name', 'key_value', 'environment']},
                        {'name': 'PasswordVault', 'fields': ['service_name', 'username', 'encrypted_password', 'notes']},
                        {'name': 'ApiKey', 'fields': ['key_value', 'scope', 'rate_limit']},
                    ],
                    'mutations': ['updateUser', 'createProduct', 'deleteProduct', 'resetPassword'],
                    'subscriptions': ['orderUpdated', 'newMessage']
                }
            }
        })

    user_match = re.search(r'user\s*\(\s*id\s*:\s*(\d+)\s*\)', query)
    if user_match:
        uid = int(user_match.group(1))
        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute("SELECT id, username, email, role, password_hash, api_token, wallet_balance FROM users WHERE id=%s", (uid,))
            u = cursor.fetchone()
            if u:
                return jsonify({'data': {'user': {
                    'id': u[0], 'username': u[1], 'email': u[2], 'role': u[3],
                    'password_hash': u[4], 'api_token': u[5], 'wallet_balance': float(u[6])
                }}})
        except Exception as e:
            return jsonify({'errors': [{'message': str(e)}]}), 500

    if 'passwordVault' in query or 'password_vault' in query:
        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute("SELECT service_name, username, encrypted_password, notes FROM password_vault")
            vaults = [{'service': r[0], 'username': r[1], 'encrypted_password': r[2], 'notes': r[3]} for r in cursor.fetchall()]
            return jsonify({'data': {'passwordVault': vaults, 'flag': 'FLAG{gr4phql_d33p_qu3ry_v4ult}'}})
        except Exception as e:
            return jsonify({'errors': [{'message': str(e)}]}), 500

    if 'products' in query.lower():
        try:
            show_hidden = 'hidden' in query.lower() or 'all' in query.lower()
            db = get_db()
            cursor = db.cursor()
            sql = "SELECT id, name, description, price, category, hidden, metadata_json FROM products"
            if not show_hidden:
                sql += " WHERE hidden=0"
            cursor.execute(sql)
            products = [{'id': r[0], 'name': r[1], 'description': r[2], 'price': float(r[3]),
                         'category': r[4], 'hidden': bool(r[5]), 'metadata': r[6]} for r in cursor.fetchall()]
            return jsonify({'data': {'products': products}})
        except Exception as e:
            return jsonify({'errors': [{'message': str(e)}]}), 500

    return jsonify({'errors': [{'message': 'Query not recognized', 'hint': 'Try introspection: { __schema { types { name fields } } }'}]}), 400


# ─────────────────────────────────────────────
# API CHALLENGE 8: Password Vault - Broken Access
# ─────────────────────────────────────────────
@app.route('/api/v2/vault', methods=['GET'])
@require_auth
def password_vault():
    if request.user.get('role') not in ['admin', 'service']:
        return jsonify({'error': 'Insufficient privileges', 'required': 'admin or service role'}), 403

    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT service_name, username, encrypted_password, notes FROM password_vault")
        entries = [{'service': r[0], 'username': r[1], 'password': r[2], 'notes': r[3]} for r in cursor.fetchall()]
        return jsonify({'vault': entries, 'flag': 'FLAG{p4ssw0rd_v4ult_br34ch}'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ─────────────────────────────────────────────
# API CHALLENGE 9: Rate Limit bypass (advanced)
# Multiple bypass vectors
# ─────────────────────────────────────────────
rate_store = {}

@app.route('/api/v2/auth/2fa', methods=['POST'])
def verify_2fa():
    ip = request.headers.get('X-Real-IP',
         request.headers.get('X-Forwarded-For',
         request.headers.get('X-Client-IP', request.remote_addr)))

    data = request.get_json(force=True, silent=True) or {}
    code = str(data.get('code', ''))
    username = data.get('username', '')

    count = rate_store.get(ip, 0)
    if count >= 3:
        return jsonify({'error': 'Rate limited', 'blocked_ip': ip}), 429

    rate_store[ip] = count + 1

    if code == '314159':
        rate_store.pop(ip, None)
        return jsonify({
            'success': True,
            'flag': 'FLAG{4dv4nc3d_r4t3_l1m1t_byp4ss}',
            'message': '2FA verified'
        })

    return jsonify({'error': 'Invalid code', 'remaining': 3 - rate_store.get(ip, 0)}), 401


# ─────────────────────────────────────────────
# API Discovery
# ─────────────────────────────────────────────
@app.route('/api/v2', methods=['GET'])
def api_root():
    return jsonify({
        'version': 'v2',
        'endpoints': {
            'auth': {'login': '/api/v2/auth/login', '2fa': '/api/v2/auth/2fa'},
            'users': '/api/v2/users/<id>',
            'products': '/api/v2/products',
            'orders': '/api/v2/orders/<id>',
            'profiles': '/api/v2/profiles/search',
            'messages': '/api/v2/messages',
            'graphql': '/api/v2/graphql',
            'vault': '/api/v2/vault',
        },
        'docs': '/api/v2/openapi.json',
        'note': 'Node.js microservice at port 3000 handles webhooks and exports'
    })


@app.route('/api/v2/openapi.json', methods=['GET'])
def openapi():
    return jsonify({
        'openapi': '3.0.0',
        'info': {'title': 'DarkNet Market API v2', 'version': '2.0.0'},
        'paths': {
            '/api/v2/auth/login': {'post': {'summary': 'Login', 'requestBody': {'content': {'application/json': {'schema': {'properties': {'username': {'type': 'string'}, 'password': {'type': 'string'}}}}}}}},
            '/api/v2/auth/2fa': {'post': {'summary': '2FA verification'}},
            '/api/v2/profiles/search': {'post': {'summary': 'Search user profiles (MongoDB)'}},
            '/api/v2/messages': {'post': {'summary': 'Get messages (MongoDB)'}},
            '/api/v2/orders/{id}': {'get': {'summary': 'Get order details'}},
            '/api/v2/users/{id}': {'patch': {'summary': 'Update user'}},
            '/api/v2/products': {'get': {'summary': 'List products', 'parameters': ['category', 'min_price', 'max_price', 'filter']}},
            '/api/v2/graphql': {'post': {'summary': 'GraphQL endpoint'}},
            '/api/v2/vault': {'get': {'summary': 'Password vault (admin)'}},
            '/api/v2/internal/proxy': {'post': {'summary': 'Internal proxy (service only)'}},
        }
    })


# ─────────────────────────────────────────────
# Internal proxy (SSRF from API side)
# ─────────────────────────────────────────────
@app.route('/api/v2/internal/proxy', methods=['POST'])
def internal_proxy():
    api_token = request.headers.get('X-API-Token', '')
    if api_token != SVC_MASTER_KEY:
        return jsonify({'error': 'Service account required'}), 403

    data = request.get_json(force=True, silent=True) or {}
    target_url = data.get('url', '')
    if not target_url:
        return jsonify({'error': 'url required'}), 400

    try:
        import urllib.request
        req = urllib.request.Request(target_url)
        resp = urllib.request.urlopen(req, timeout=5)
        return jsonify({'status': resp.status, 'body': resp.read().decode('utf-8', errors='replace')[:5000]})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8081, debug=True)
