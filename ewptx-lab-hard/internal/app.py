import os
from flask import Flask, request, jsonify, redirect

app = Flask(__name__)

GATEWAY_KEY = 'igk_7f8e9d0c1b2a3948576f0e1d2c3b4a59'


@app.route('/')
def index():
    return jsonify({
        'service': 'DarkNet Internal Service',
        'version': '3.5.0',
        'warning': 'INTERNAL ONLY - not internet-facing',
        'endpoints': ['/admin', '/metadata', '/credentials', '/secrets', '/deploy', '/health', '/flag'],
        'gateway': 'Access via gateway:8888 with X-Gateway-Key header'
    })


@app.route('/health')
def health():
    return jsonify({'status': 'healthy', 'uptime': '168h 22m', 'last_deploy': '2024-01-14T22:00:00Z'})


@app.route('/admin')
def admin():
    return jsonify({
        'admin_panel': True,
        'flag': 'FLAG{ssrf_mult1_h0p_1nt3rn4l}',
        'capabilities': ['user_management', 'db_admin', 'log_viewer', 'deploy_trigger'],
        'database': {'host': 'db', 'port': 3306, 'user': 'root', 'password': 'darknet_root_pass'},
        'mongo': {'host': 'mongo', 'port': 27017, 'database': 'darknet_sessions'},
    })


@app.route('/metadata')
def metadata():
    return jsonify({
        'cloud_provider': 'AWS',
        'instance_id': 'i-0deadbeef1337cafe',
        'instance_type': 'c5.2xlarge',
        'region': 'eu-west-1',
        'availability_zone': 'eu-west-1a',
        'security_groups': ['sg-darknet-internal', 'sg-darknet-db'],
        'iam_role': {
            'name': 'DarkNet-InternalService-Role',
            'arn': 'arn:aws:iam::123456789012:role/DarkNet-InternalService-Role'
        },
        'credentials': {
            'access_key_id': 'AKIAIOSFODNN7DARKNET',
            'secret_access_key': 'wJalrXUtnFEMI/K7MDENG/DarkNetExampleKey2024',
            'session_token': 'FwoGZXIvYXdzEBY...(truncated for security)',
            'expiration': '2025-06-30T23:59:59Z'
        },
        'user_data': 'IyEvYmluL2Jhc2gKIyBEYXJrTmV0IGJvb3RzdHJhcCBzY3JpcHQ=',
        'flag': 'FLAG{cl0ud_m3t4_mult1_h0p_ssrf}'
    })


@app.route('/credentials')
def credentials():
    token = request.headers.get('X-Internal-Token', '') or request.headers.get('X-Gateway-Key', '')
    if token != GATEWAY_KEY:
        return jsonify({'error': 'Internal auth required', 'hint': 'X-Internal-Token or X-Gateway-Key'}), 401

    return jsonify({
        'service_accounts': [
            {'service': 'mysql-primary', 'user': 'root', 'password': 'darknet_root_pass', 'host': 'db:3306'},
            {'service': 'mongodb', 'user': 'admin', 'password': 'mongo_admin_2024', 'host': 'mongo:27017'},
            {'service': 'redis', 'user': 'default', 'password': 'redis_darknet_pass', 'host': 'redis:6379'},
            {'service': 'vault', 'user': 'vault-root', 'token': 'hvs.darknet_vault_root_token_2024', 'host': 'vault.internal:8200'},
        ],
        'api_keys': {
            'stripe': 'sk_live_darknet_EXAMPLE_stripe_key_2024',
            'sendgrid': 'SG.darknet_sendgrid_api_key_example',
            'aws_ses': 'AKIAIOSFODNN7DARKNETSES',
        },
        'flag': 'FLAG{1nt3rn4l_cr3ds_ch41n_4cc3ss}'
    })


@app.route('/secrets')
def secrets():
    return jsonify({
        'encryption': {
            'master_key': 'emk_AESGCM256_deadbeefcafebabe1337',
            'backup_key': 'ebk_AESGCM256_c0ffeebadd00df00d',
            'signing_key': 'esk_ED25519_1337cafe0xdeadbeef',
        },
        'jwt': {
            'rsa_private_key': '(stored in /opt/keys/jwt_rsa.pem)',
            'hmac_secret': 'darknet_hmac_s3cr3t_2024_pr0d',
        },
        'flag': 'FLAG{s3cr3ts_3ndp01nt_ch41n}'
    })


@app.route('/deploy', methods=['POST'])
def deploy():
    data = request.get_json(force=True, silent=True) or {}
    service = data.get('service', '')
    version = data.get('version', '')
    return jsonify({
        'status': 'deployed',
        'service': service,
        'version': version,
        'flag': 'FLAG{ssrf_p0st_d3pl0y_ch41n}',
        'message': f'Service {service} deployed to version {version}'
    })


@app.route('/flag')
def flag():
    return jsonify({'flag': 'FLAG{y0u_r34ch3d_th3_1nt3rn4l_fl4g}', 'congrats': 'Full SSRF chain completed'})


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
