db = db.getSiblingDB('darknet_sessions');

db.createCollection('sessions');
db.createCollection('api_logs');
db.createCollection('user_profiles');
db.createCollection('messages');

db.user_profiles.insertMany([
    {
        user_id: 1,
        username: 'darkadmin',
        preferences: { theme: 'dark', language: 'en', notifications: true },
        pgp_key: '-----BEGIN PGP PUBLIC KEY BLOCK-----\n(admin PGP key)\n-----END PGP PUBLIC KEY BLOCK-----',
        secret_note: 'FLAG{n0sql_1nj3ct10n_pr0f1l3_dump}',
        login_history: [
            { ip: '10.0.0.1', timestamp: '2024-01-15T10:00:00Z', success: true },
            { ip: '192.168.1.50', timestamp: '2024-01-14T08:30:00Z', success: true }
        ]
    },
    {
        user_id: 2,
        username: 'vendor_x',
        preferences: { theme: 'dark', language: 'en', notifications: false },
        pgp_key: null,
        login_history: [
            { ip: '10.0.0.5', timestamp: '2024-01-15T12:00:00Z', success: true }
        ]
    },
    {
        user_id: 3,
        username: 'buyer_bob',
        preferences: { theme: 'light', language: 'en', notifications: true },
        pgp_key: null,
        login_history: []
    }
]);

db.messages.insertMany([
    {
        from_user: 'vendor_x',
        to_user: 'darkadmin',
        subject: 'New exploit ready',
        body: 'The VPN zero-day is ready for listing. Tested on 3 targets.',
        encrypted: false,
        read: true,
        timestamp: '2024-01-14T15:00:00Z'
    },
    {
        from_user: 'darkadmin',
        to_user: 'vendor_x',
        subject: 'RE: New exploit ready',
        body: 'Listed. Internal API key for automated uploads: igk_7f8e9d0c1b2a3948576f0e1d2c3b4a59',
        encrypted: false,
        read: true,
        timestamp: '2024-01-14T15:30:00Z'
    },
    {
        from_user: 'system',
        to_user: 'darkadmin',
        subject: 'Security Alert',
        body: 'Backup credentials rotated. New master: FLAG{m0ng0_m3ss4g3_l34k_ch41n}',
        encrypted: false,
        read: false,
        timestamp: '2024-01-15T00:00:00Z'
    }
]);

db.api_logs.insertMany([
    {
        endpoint: '/api/v2/admin/export',
        method: 'GET',
        user: 'darkadmin',
        ip: '10.0.0.1',
        status: 200,
        timestamp: '2024-01-15T10:05:00Z',
        response_hash: 'sha256:a1b2c3d4...'
    },
    {
        endpoint: '/api/v2/products',
        method: 'POST',
        user: 'vendor_x',
        ip: '10.0.0.5',
        status: 201,
        timestamp: '2024-01-15T12:10:00Z',
        request_body: { name: 'test', price: 100 }
    }
]);
