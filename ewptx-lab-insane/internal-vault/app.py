import os
import json
from flask import Flask, request, jsonify

app = Flask(__name__)

MASTER_TOKEN = 'ivt_MASTER_0xdeadbeefcafebabe1337c0de99'

VAULT_DATA = {
    'auth/jwt/rsa-private': {'value': '-----BEGIN RSA PRIVATE KEY-----\n(full key stored internally)\n-----END RSA PRIVATE KEY-----', 'version': 3},
    'auth/jwt/rsa-public': {'value': '-----BEGIN PUBLIC KEY-----\n(public key)\n-----END PUBLIC KEY-----', 'version': 3},
    'auth/hmac-secret': {'value': 'shadow_hmac_ultraS3cr3t_2024!@#', 'version': 5},
    'auth/oauth/signing-key': {'value': 'oauth_sign_k3y_sh4d0w_c0rp_2024', 'version': 2},
    'infra/db/root-password': {'value': 'shadow_root_pass', 'version': 1},
    'infra/redis/password': {'value': 'r3d1s_sh4d0w_p4ss_2024', 'version': 1},
    'infra/aws/access-key': {'value': 'AKIAIOSFODNN7SHADOW', 'version': 2},
    'infra/aws/secret-key': {'value': 'wJalrXUtnFEMI/ShadowCorpSecretKey2024', 'version': 2},
    'infra/aws/session-token': {'value': 'FwoGZXIvYXdzEBY...(session-token)', 'version': 2},
    'app/encryption/master-key': {'value': 'emk_shadow_master_key_2024', 'version': 4},
    'app/signing/ed25519': {'value': 'ed25519_shadow_signing_key_prod', 'version': 1},
    'flags/ultimate': {'value': 'FLAG{1ns4n3_v4ult_ult1m4t3_br34ch}', 'version': 1},
    'flags/chain-complete': {'value': 'FLAG{full_k1ll_ch41n_c0mpl3t3}', 'version': 1},
}


def verify_token():
    token = request.headers.get('X-Vault-Token', '')
    if not token:
        token = request.headers.get('Authorization', '').replace('Bearer ', '')
    return token == MASTER_TOKEN


@app.route('/')
def index():
    return jsonify({
        'service': 'Shadow Corp Internal Vault',
        'version': '4.0.0',
        'status': 'sealed' if not verify_token() else 'unsealed',
        'warning': 'CRITICAL INTERNAL SERVICE - unauthorized access will be logged',
        'endpoints': ['/v1/secret/data/<path>', '/v1/secret/list', '/v1/sys/health',
                      '/v1/sys/seal-status', '/v1/auth/token/lookup-self',
                      '/webhook-receiver', '/admin/emergency-access'],
        'auth': 'X-Vault-Token header required',
    })


@app.route('/v1/sys/health')
def sys_health():
    return jsonify({
        'initialized': True, 'sealed': False, 'standby': False,
        'performance_standby': False, 'server_time_utc': '2024-01-15T10:00:00Z',
        'version': '1.15.0', 'cluster_name': 'shadow-corp-vault',
        'cluster_id': 'a1b2c3d4-e5f6-7890-abcd-ef1234567890',
    })


@app.route('/v1/sys/seal-status')
def seal_status():
    return jsonify({
        'type': 'shamir', 'initialized': True, 'sealed': False,
        'total_shares': 5, 'threshold': 3, 'version': '1.15.0',
        'storage_type': 'consul', 'ha_enabled': True,
    })


@app.route('/v1/auth/token/lookup-self')
def lookup_self():
    if not verify_token():
        return jsonify({'errors': ['permission denied']}), 403

    return jsonify({
        'data': {
            'accessor': 'acc_0xdeadbeef',
            'creation_time': 1705312000,
            'display_name': 'root',
            'entity_id': '',
            'expire_time': None,
            'explicit_max_ttl': 0,
            'id': MASTER_TOKEN,
            'policies': ['root'],
            'renewable': False,
            'type': 'service',
            'flag': 'FLAG{v4ult_t0k3n_l00kup_s3lf}',
        }
    })


@app.route('/v1/secret/list')
def secret_list():
    if not verify_token():
        return jsonify({'errors': ['permission denied']}), 403

    return jsonify({
        'data': {
            'keys': list(VAULT_DATA.keys()),
            'total': len(VAULT_DATA),
        },
        'flag': 'FLAG{v4ult_s3cr3t_l1st_4cc3ss}',
    })


@app.route('/v1/secret/data/<path:secret_path>')
def get_secret(secret_path):
    if not verify_token():
        return jsonify({'errors': ['permission denied']}), 403

    if secret_path in VAULT_DATA:
        return jsonify({
            'data': {
                'data': {secret_path: VAULT_DATA[secret_path]['value']},
                'metadata': {
                    'version': VAULT_DATA[secret_path]['version'],
                    'created_time': '2024-01-01T00:00:00Z',
                    'deletion_time': '',
                    'destroyed': False,
                }
            }
        })

    return jsonify({'errors': [f'secret not found at path: {secret_path}']}), 404


@app.route('/webhook-receiver', methods=['POST'])
def webhook_receiver():
    """Receives webhooks from other services - logs them."""
    data = request.get_json(force=True, silent=True) or {}
    sig = request.headers.get('X-Webhook-Signature', '')

    return jsonify({
        'received': True,
        'event': data.get('event', 'unknown'),
        'signature_present': bool(sig),
        'vault_status': 'unsealed',
        'flag': 'FLAG{w3bh00k_2_v4ult_ch41n}',
    })


@app.route('/admin/emergency-access', methods=['POST'])
def emergency_access():
    """Emergency access - accepts any token from PDF service or webhook service."""
    internal_svc = request.headers.get('X-Internal-Service', '')
    vault_token = request.headers.get('X-Vault-Token', '')

    if internal_svc in ('pdf-generator', 'webhook-processor') or vault_token == MASTER_TOKEN:
        return jsonify({
            'access_granted': True,
            'mode': 'emergency',
            'all_secrets': {k: v['value'] for k, v in VAULT_DATA.items()},
            'flag': 'FLAG{3m3rg3ncy_4cc3ss_v14_ssrf_ch41n}',
        })

    return jsonify({'error': 'Emergency access denied', 'required': 'Internal service header or vault token'}), 403


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=7777, debug=False)
