db = db.getSiblingDB('shadow_corp');

db.sessions.insertMany([
    { sid: 'sess_shadow_root_active', user_id: 1, username: 'shadow_root', role: 'superadmin', ip: '10.0.0.1', csrf_token: 'csrf_root_token_abc123', expires: '2025-12-31', data: { last_action: 'vault_access', flag: 'FLAG{s3ss10n_f1x4t10n_h1j4ck}' }},
    { sid: 'sess_admin_ops_active', user_id: 2, username: 'admin_ops', role: 'admin', ip: '10.0.0.5', csrf_token: 'csrf_admin_token_def456', expires: '2025-12-31', data: {} },
]);

db.cache_entries.insertMany([
    { key: 'page:/admin/dashboard', content: '<html><h1>Admin Dashboard</h1><p>Internal metrics...</p></html>', headers: {'Content-Type': 'text/html', 'X-Cache': 'HIT'}, ttl: 3600, created: new Date() },
    { key: 'page:/api/v3/config', content: '{"jwt_secret":"shadow_hmac_ultraS3cr3t_2024!@#","redis":"redis:6379","flag":"FLAG{c4ch3_p01s0n1ng_k3y_l34k}"}', headers: {'Content-Type': 'application/json', 'X-Cache': 'HIT'}, ttl: 7200, created: new Date() },
]);

db.graphql_logs.insertMany([
    { query: '{ users { id username role } }', user: 'admin_ops', depth: 2, cost: 5, blocked: false, timestamp: new Date() },
    { query: '{ user(id:1) { documents { content } } }', user: 'anonymous', depth: 4, cost: 50, blocked: true, reason: 'depth_exceeded', timestamp: new Date() },
]);

db.dns_records.insertMany([
    { hostname: 'api.shadow-corp.internal', ip: '10.0.0.10', type: 'A', ttl: 300 },
    { hostname: 'vault.shadow-corp.internal', ip: '10.0.0.20', type: 'A', ttl: 60 },
    { hostname: 'pdf.shadow-corp.internal', ip: '10.0.0.30', type: 'A', ttl: 300 },
    { hostname: 'rebind.shadow-corp.internal', ip: '127.0.0.1', type: 'A', ttl: 0, note: 'DNS rebinding test record - TTL=0 causes re-resolution' },
]);
