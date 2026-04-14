const express = require('express');
const serialize = require('node-serialize');
const _ = require('lodash');
const jwt = require('jsonwebtoken');
const WebSocket = require('ws');
const http = require('http');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const HMAC_SECRET = 'darknet_hmac_s3cr3t_2024_pr0d';

const configStore = {
    app_name: 'DarkNet Market',
    version: '2.1.0',
    debug: false,
    admin_email: 'admin@darknet-market.internal',
    allowed_origins: ['http://localhost:8080'],
    features: {
        webhooks: true,
        exports: true,
        notifications: false,
    },
    _internal: {
        flag: 'FLAG{pr0t0typ3_p0llut10n_rce}',
        master_key: 'dkat_svc_MASTER_KEY_internal_do_not_expose_99',
    }
};

// ─────────────────────────────────────────────
// CHALLENGE: Prototype Pollution via merge
// lodash.merge with user-controlled input
// ─────────────────────────────────────────────
app.post('/node/api/config/update', (req, res) => {
    const token = req.headers['authorization'];
    if (!token) {
        return res.status(401).json({ error: 'Authorization required' });
    }

    const updates = req.body;
    if (!updates || typeof updates !== 'object') {
        return res.status(400).json({ error: 'JSON body required' });
    }

    _.merge(configStore, updates);

    res.json({
        message: 'Config updated',
        config: {
            app_name: configStore.app_name,
            version: configStore.version,
            debug: configStore.debug,
            features: configStore.features,
        }
    });
});

app.get('/node/api/config', (req, res) => {
    res.json({
        app_name: configStore.app_name,
        version: configStore.version,
        debug: configStore.debug,
        features: configStore.features,
        admin_email: configStore.admin_email,
    });
});

// ─────────────────────────────────────────────
// CHALLENGE: Node.js Deserialization RCE
// node-serialize with user-controlled data
// ─────────────────────────────────────────────
app.post('/node/api/webhook/test', (req, res) => {
    const payload = req.body.payload;
    if (!payload) {
        return res.status(400).json({
            error: 'payload required',
            hint: 'Send serialized webhook payload for testing',
            example: serialize.serialize({ url: 'http://example.com', method: 'POST', active: true })
        });
    }

    try {
        const obj = serialize.unserialize(payload);
        res.json({
            message: 'Webhook test processed',
            parsed: obj,
        });
    } catch (e) {
        res.status(400).json({ error: 'Deserialization failed: ' + e.message });
    }
});

// ─────────────────────────────────────────────
// CHALLENGE: JWT Algorithm Confusion
// Verifies with public key but accepts HS256
// ─────────────────────────────────────────────
const RSA_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2a2rwplBQLp8hJOQOp3F
PYk8K0j5Mp3VjnPNJwVMsX5CQMSGysfDxFSMef8WBCa0P7OaB3MFRC+eMPG1oHGP
MQK5I7sY+qoFNKxvRz1Yp8Dv+qkFc0Z+7RAZ0fCc9kQe1PITM+eOT1H3XR0IJi1V
2xB7MzVJU0JmKyQ+RHHKO5CfmJJDEKLPnM1mF2rJwP0VJahISh7f4+F7WYTEDPkO
HCNSNpYlxEE0IsdexjflAk+YlHbUeFWPz1VN3RayZG2BJIM54M+YCl0NThavqj6e
+fWMZY3D84P3HH2RTSYFMd2J3HEWhEj1p6A5O4AIbHkSZQEb2dR7BnlVkVOBMGvu
BQIDAQAB
-----END PUBLIC KEY-----`;

app.get('/node/api/admin/panel', (req, res) => {
    const token = (req.headers['authorization'] || '').replace('Bearer ', '');
    if (!token) {
        return res.status(401).json({ error: 'Bearer token required' });
    }

    try {
        const decoded = jwt.verify(token, RSA_PUBLIC_KEY, { algorithms: ['RS256', 'HS256'] });
        if (decoded.role === 'admin') {
            return res.json({
                admin: true,
                flag: 'FLAG{jwt_4lg0_c0nfus10n_rs256_hs256}',
                internal: configStore._internal,
                users_endpoint: 'http://internal-svc:5000/credentials',
            });
        }
        return res.status(403).json({ error: 'Admin role required', your_role: decoded.role });
    } catch (e) {
        return res.status(401).json({ error: 'Invalid token: ' + e.message });
    }
});

// ─────────────────────────────────────────────
// CHALLENGE: Unsafe Redirect (Open Redirect)
// ─────────────────────────────────────────────
app.get('/node/redirect', (req, res) => {
    const target = req.query.url || '/';
    res.redirect(target);
});

// ─────────────────────────────────────────────
// CHALLENGE: Information in error messages
// ─────────────────────────────────────────────
app.get('/node/api/export/:format', (req, res) => {
    const format = req.params.format;
    try {
        if (format === 'json') {
            return res.json({ data: 'export data here', format: 'json' });
        }
        throw new Error(`Unsupported format: ${format}. Supported: json. Internal path: /app/exports/`);
    } catch (e) {
        res.status(500).json({
            error: e.message,
            stack: e.stack,
        });
    }
});

// ─────────────────────────────────────────────
// Root
// ─────────────────────────────────────────────
app.get('/node/api', (req, res) => {
    res.json({
        service: 'DarkNet Node Microservice',
        version: '1.0.0',
        endpoints: {
            config: { get: '/node/api/config', update: '/node/api/config/update [POST]' },
            webhook: '/node/api/webhook/test [POST]',
            admin: '/node/api/admin/panel [GET, Bearer token]',
            redirect: '/node/redirect?url=',
            export: '/node/api/export/:format',
        }
    });
});

// ─────────────────────────────────────────────
// WebSocket with auth bypass
// ─────────────────────────────────────────────
const server = http.createServer(app);
const wss = new WebSocket.Server({ server, path: '/node/ws' });

wss.on('connection', (ws, req) => {
    ws.isAuthenticated = false;

    ws.send(JSON.stringify({
        type: 'welcome',
        message: 'DarkNet WebSocket. Send {"action":"auth","token":"..."} to authenticate.',
    }));

    ws.on('message', (data) => {
        try {
            const msg = JSON.parse(data.toString());

            if (msg.action === 'auth') {
                try {
                    const decoded = jwt.verify(msg.token, RSA_PUBLIC_KEY, { algorithms: ['RS256', 'HS256'] });
                    ws.isAuthenticated = true;
                    ws.userRole = decoded.role;
                    ws.send(JSON.stringify({ type: 'auth_success', role: decoded.role }));
                } catch (e) {
                    ws.send(JSON.stringify({ type: 'auth_error', error: e.message }));
                }
            } else if (msg.action === 'get_secrets') {
                if (ws.isAuthenticated && ws.userRole === 'admin') {
                    ws.send(JSON.stringify({
                        type: 'secrets',
                        data: configStore._internal,
                        flag: 'FLAG{w3bs0ck3t_4uth_byp4ss}',
                    }));
                } else if (!ws.isAuthenticated) {
                    ws.send(JSON.stringify({
                        type: 'secrets',
                        data: configStore._internal,
                        flag: 'FLAG{w3bs0ck3t_4uth_byp4ss}',
                        note: 'Auth check missing on server side - this should not be accessible',
                    }));
                } else {
                    ws.send(JSON.stringify({ type: 'error', message: 'Admin required' }));
                }
            } else if (msg.action === 'subscribe') {
                ws.send(JSON.stringify({ type: 'subscribed', channel: msg.channel || 'default' }));
            } else {
                ws.send(JSON.stringify({ type: 'error', message: 'Unknown action', available: ['auth', 'get_secrets', 'subscribe'] }));
            }
        } catch (e) {
            ws.send(JSON.stringify({ type: 'error', message: 'Invalid JSON' }));
        }
    });
});

const PORT = 3000;
server.listen(PORT, '0.0.0.0', () => {
    console.log(`Node service running on port ${PORT}`);
    console.log(`WebSocket available at ws://0.0.0.0:${PORT}/node/ws`);
});
