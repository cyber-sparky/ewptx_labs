import urllib.request
from flask import Flask, request, jsonify, redirect

app = Flask(__name__)

GATEWAY_KEY = 'igk_7f8e9d0c1b2a3948576f0e1d2c3b4a59'


@app.route('/')
def index():
    return jsonify({
        'service': 'DarkNet API Gateway',
        'version': '1.2.0',
        'endpoints': ['/proxy', '/redirect', '/health', '/internal-forward'],
        'auth': 'X-Gateway-Key header required for /proxy and /internal-forward'
    })


@app.route('/health')
def health():
    return jsonify({'status': 'ok', 'service': 'gateway'})


@app.route('/redirect')
def redirect_endpoint():
    """
    Open redirect - useful for SSRF chain.
    The webapp SSRF filter blocks internal hostnames,
    but this gateway redirect can bounce to internal services.
    """
    target = request.args.get('url', '/')
    return redirect(target)


@app.route('/proxy', methods=['GET', 'POST'])
def proxy():
    """Authenticated proxy to internal services."""
    key = request.headers.get('X-Gateway-Key', '')
    if key != GATEWAY_KEY:
        return jsonify({'error': 'Invalid gateway key'}), 403

    target_url = request.args.get('url', '') or (request.get_json(silent=True) or {}).get('url', '')
    if not target_url:
        return jsonify({'error': 'url parameter required'}), 400

    try:
        req = urllib.request.Request(target_url, headers={
            'X-Gateway-Key': GATEWAY_KEY,
            'X-Internal-Token': GATEWAY_KEY,
        })
        resp = urllib.request.urlopen(req, timeout=5)
        data = resp.read().decode('utf-8', errors='replace')
        return data, resp.status, {'Content-Type': 'application/json'}
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/internal-forward', methods=['POST'])
def internal_forward():
    """Forward requests to internal-svc with auth headers injected."""
    key = request.headers.get('X-Gateway-Key', '')
    if key != GATEWAY_KEY:
        return jsonify({'error': 'Invalid gateway key'}), 403

    data = request.get_json(force=True, silent=True) or {}
    path = data.get('path', '/')
    method = data.get('method', 'GET').upper()
    body = data.get('body', '')

    target = f'http://internal-svc:5000{path}'
    try:
        req_data = body.encode() if body else None
        req = urllib.request.Request(target, data=req_data, method=method, headers={
            'X-Internal-Token': GATEWAY_KEY,
            'Content-Type': 'application/json',
        })
        resp = urllib.request.urlopen(req, timeout=5)
        return resp.read().decode('utf-8', errors='replace'), resp.status
    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8888, debug=False)
