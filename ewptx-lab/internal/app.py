import os
from flask import Flask, request, jsonify

app = Flask(__name__)

INTERNAL_TOKEN = 'ist_supersecrettoken123'


@app.route('/')
def index():
    return jsonify({
        'service': 'eCorp Internal API',
        'version': '3.2.1',
        'warning': 'This service should NOT be accessible from the internet',
        'endpoints': ['/admin', '/metadata', '/credentials', '/flag', '/health']
    })


@app.route('/health')
def health():
    return jsonify({'status': 'healthy', 'service': 'internal-api', 'uptime': '72h 34m'})


@app.route('/admin')
def admin():
    return jsonify({
        'admin_panel': True,
        'message': 'Internal administration endpoint',
        'flag': 'FLAG{ssrf_1nt3rn4l_s3rv1c3_4cc3ss}',
        'actions': ['restart_service', 'view_logs', 'dump_db', 'reset_password'],
        'database': {
            'host': 'db',
            'port': 3306,
            'credentials': 'root:ewptx_root_pass'
        }
    })


@app.route('/metadata')
def metadata():
    """Simulates cloud metadata service (like AWS EC2 169.254.169.254)."""
    return jsonify({
        'instance_id': 'i-0abc123def456789',
        'instance_type': 't3.medium',
        'region': 'us-east-1',
        'security_groups': ['sg-webapp', 'sg-internal'],
        'iam_role': 'eCorp-WebApp-Role',
        'credentials': {
            'access_key': 'AKIAIOSFODNN7EXAMPLE',
            'secret_key': 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
            'token': 'FwoGZXIvYXdzEBYaDH...(truncated)',
            'expiration': '2024-12-31T23:59:59Z'
        },
        'flag': 'FLAG{cl0ud_m3t4d4t4_ssrf_ch41n}'
    })


@app.route('/credentials')
def credentials():
    token = request.headers.get('X-Internal-Token', '')
    if token == INTERNAL_TOKEN:
        return jsonify({
            'service_accounts': [
                {'name': 'db-backup', 'password': 'bkp_s3cur3_p4ss!', 'host': 'db'},
                {'name': 'monitoring', 'password': 'mon1t0r_2024', 'host': 'grafana.internal'},
                {'name': 'deploy-bot', 'password': 'depl0y_aut0m4t3', 'host': 'jenkins.internal'},
            ],
            'flag': 'FLAG{1nt3rn4l_cr3d3nt14ls_4cc3ss}'
        })
    return jsonify({
        'error': 'Authentication required',
        'hint': 'Provide X-Internal-Token header'
    }), 401


@app.route('/admin/reset-password', methods=['POST'])
def reset_password():
    data = request.get_json(force=True, silent=True) or {}
    username = data.get('username', '')
    new_password = data.get('new_password', '')

    if not username or not new_password:
        return jsonify({'error': 'username and new_password required'}), 400

    return jsonify({
        'message': f'Password for {username} has been reset',
        'flag': 'FLAG{ssrf_p0st_r3qu3st_ch41n}'
    })


@app.route('/logs')
def logs():
    return jsonify({
        'recent_logs': [
            {'timestamp': '2024-01-15T10:23:45Z', 'level': 'INFO', 'message': 'User admin logged in from 10.0.0.5'},
            {'timestamp': '2024-01-15T10:24:12Z', 'level': 'WARN', 'message': 'Failed login attempt for user admin from 10.0.0.99'},
            {'timestamp': '2024-01-15T10:25:00Z', 'level': 'ERROR', 'message': 'SQL syntax error in query: SELECT * FROM users WHERE id=1 OR 1=1'},
            {'timestamp': '2024-01-15T10:30:00Z', 'level': 'INFO', 'message': 'Backup completed: /opt/backups/db_20240115.sql.gz'},
            {'timestamp': '2024-01-15T10:35:00Z', 'level': 'DEBUG', 'message': 'JWT secret rotation skipped - current: ewptx_weak_secret_2024'},
        ]
    })


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
