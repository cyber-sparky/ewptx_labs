import os
import json
import hmac
import hashlib
import urllib.request
import socket
import struct
from flask import Flask, request, jsonify

app = Flask(__name__)

SIGNING_KEY = 'webhook_sign_key_hmac_sha256_2024'


@app.route('/')
def index():
    return jsonify({
        'service': 'Shadow Corp Webhook Processor',
        'version': '1.5.0',
        'endpoints': ['/process', '/validate', '/dns-lookup', '/health'],
    })


@app.route('/health')
def health():
    return jsonify({'status': 'healthy', 'service': 'webhook-svc'})


# ─────────────────────────────────────────────
# Webhook Processing - makes outbound HTTP requests
# SSRF via webhook URL + DNS rebinding simulation
# ─────────────────────────────────────────────
@app.route('/process', methods=['POST'])
def process_webhook():
    data = request.get_json(force=True, silent=True) or {}
    url = data.get('url', '')
    payload = data.get('payload', {})
    signing_secret = data.get('secret', SIGNING_KEY)

    if not url:
        return jsonify({'error': 'url required'}), 400

    sig = hmac.new(signing_secret.encode(), json.dumps(payload).encode(), hashlib.sha256).hexdigest()

    try:
        req_data = json.dumps(payload).encode()
        req = urllib.request.Request(url, data=req_data, method='POST', headers={
            'Content-Type': 'application/json',
            'X-Webhook-Signature': f'sha256={sig}',
            'X-Internal-Service': 'webhook-processor',
        })
        response = urllib.request.urlopen(req, timeout=10)
        resp_body = response.read().decode('utf-8', errors='replace')

        return jsonify({
            'status': 'delivered',
            'response_code': response.status,
            'response_body': resp_body[:5000],
            'signature': sig,
        })
    except Exception as e:
        return jsonify({'error': str(e), 'url': url}), 500


# ─────────────────────────────────────────────
# DNS Lookup - simulates DNS rebinding
# First lookup returns safe IP, subsequent lookups
# can return internal IPs (simulated with TTL=0 records)
# ─────────────────────────────────────────────
@app.route('/dns-lookup', methods=['GET', 'POST'])
def dns_lookup():
    hostname = request.args.get('host', '') or (request.get_json(silent=True) or {}).get('host', '')
    if not hostname:
        return jsonify({'error': 'host parameter required'}), 400

    try:
        ip = socket.gethostbyname(hostname)
        is_internal = ip.startswith(('10.', '172.16.', '172.17.', '192.168.', '127.'))

        return jsonify({
            'hostname': hostname,
            'resolved_ip': ip,
            'is_internal': is_internal,
            'flag': 'FLAG{dns_r3b1nd1ng_1nt3rn4l}' if is_internal else None,
            'note': 'DNS rebinding: if TTL=0, re-resolve may return different IP' if is_internal else None,
        })
    except socket.gaierror as e:
        return jsonify({'error': f'DNS resolution failed: {str(e)}', 'hostname': hostname}), 500


# ─────────────────────────────────────────────
# Webhook signature validation (for learning)
# ─────────────────────────────────────────────
@app.route('/validate', methods=['POST'])
def validate_webhook():
    data = request.get_json(force=True, silent=True) or {}
    payload = data.get('payload', '')
    provided_sig = data.get('signature', '')
    secret = data.get('secret', SIGNING_KEY)

    expected = hmac.new(secret.encode(), json.dumps(payload).encode(), hashlib.sha256).hexdigest()

    if hmac.compare_digest(provided_sig, f'sha256={expected}'):
        return jsonify({'valid': True, 'message': 'Signature matches'})

    return jsonify({
        'valid': False,
        'message': 'Signature mismatch',
        'hint': 'Use HMAC-SHA256 with the webhook secret',
        'expected_format': 'sha256=<hex_digest>',
    })


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=6666, debug=False)
