'use strict';

const http = require('http');
const express = require('express');
const axios = require('axios');
const jwt = require('jsonwebtoken');
const lodash = require('lodash');
const mysql = require('mysql2/promise');
const WebSocket = require('ws');
const {
  graphql,
  GraphQLSchema,
  GraphQLObjectType,
  GraphQLString,
  GraphQLInt,
  GraphQLList,
  GraphQLNonNull,
} = require('graphql');

const PORT = 3000;
const HOST = '0.0.0.0';
const JWT_SECRET = 'shadow_hmac_ultraS3cr3t_2024!@#';

const MYSQL_CONFIG = {
  host: 'db',
  port: 3306,
  user: 'root',
  password: 'shadow_root_pass',
  database: 'shadow_corp',
  waitForConnections: true,
  connectionLimit: 10,
};

/** Mutable server config; intentionally merged with lodash.merge (prototype pollution). */
let config = { debug: false };

let pool;

function debugState() {
  const ownDebug =
    Object.prototype.hasOwnProperty.call(config, 'debug') && config.debug === true;
  const pollutedProbe = {};
  const viaPollution = pollutedProbe.debug === true && !ownDebug;
  const on = ownDebug || viaPollution;
  return { on, viaPollution };
}

function verifyJwtFromHeader(authHeader) {
  if (!authHeader || typeof authHeader !== 'string') return null;
  const m = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  try {
    return jwt.verify(m[1], JWT_SECRET, { algorithms: ['HS256'] });
  } catch {
    return null;
  }
}

function buildGraphQLSchema() {
  const UserType = new GraphQLObjectType({
    name: 'User',
    fields: () => ({
      id: { type: new GraphQLNonNull(GraphQLInt) },
      username: { type: GraphQLString },
      email: { type: GraphQLString },
      role: { type: GraphQLString },
      api_key: { type: GraphQLString },
      wallet: { type: GraphQLString },
      metadata_json: { type: GraphQLString },
      documents: {
        type: new GraphQLNonNull(new GraphQLList(new GraphQLNonNull(DocumentType))),
        resolve: async (user) => {
          const [rows] = await pool.query(
            'SELECT id, uuid, title, content, visibility, owner_id FROM documents WHERE owner_id = ?',
            [user.id]
          );
          return rows.map(mapDocumentRow);
        },
      },
    }),
  });

  const DocumentType = new GraphQLObjectType({
    name: 'Document',
    fields: () => ({
      id: { type: new GraphQLNonNull(GraphQLInt) },
      uuid: { type: GraphQLString },
      title: { type: GraphQLString },
      content: { type: GraphQLString },
      visibility: { type: GraphQLString },
      owner_id: { type: GraphQLInt },
      owner: {
        type: UserType,
        resolve: async (doc) => {
          if (doc.owner_id == null) return null;
          const [rows] = await pool.query(
            'SELECT id, username, email, role, api_key, wallet, metadata_json FROM users WHERE id = ? LIMIT 1',
            [doc.owner_id]
          );
          return rows[0] ? mapUserRow(rows[0]) : null;
        },
      },
    }),
  });

  const SecretType = new GraphQLObjectType({
    name: 'Secret',
    fields: {
      path: { type: new GraphQLNonNull(GraphQLString) },
      value: { type: new GraphQLNonNull(GraphQLString) },
      env: { type: GraphQLString },
    },
  });

  const schema = new GraphQLSchema({
    query: new GraphQLObjectType({
      name: 'Query',
      fields: {
        lab_introspection_marker: {
          type: GraphQLString,
          description:
            'FLAG{gr4phql_b4tch1ng_d3pth_4bus3} — exposed via schema introspection.',
          resolve: () =>
            'This field exists so introspection surfaces the lab flag; nested User↔Document resolvers enable depth abuse.',
        },
        users: {
          type: new GraphQLNonNull(new GraphQLList(new GraphQLNonNull(UserType))),
          resolve: async () => {
            const [rows] = await pool.query(
              'SELECT id, username, email, role, api_key, wallet, metadata_json FROM users'
            );
            return rows.map(mapUserRow);
          },
        },
        documents: {
          type: new GraphQLNonNull(new GraphQLList(new GraphQLNonNull(DocumentType))),
          resolve: async () => {
            const [rows] = await pool.query(
              'SELECT id, uuid, title, content, visibility, owner_id FROM documents'
            );
            return rows.map(mapDocumentRow);
          },
        },
        secrets: {
          type: new GraphQLNonNull(new GraphQLList(new GraphQLNonNull(SecretType))),
          resolve: async () => {
            const [rows] = await pool.query(
              'SELECT path, value, env FROM secrets_vault'
            );
            return rows;
          },
        },
      },
    }),
  });

  return schema;
}

function mapUserRow(row) {
  return {
    id: row.id,
    username: row.username,
    email: row.email,
    role: row.role,
    api_key: row.api_key,
    wallet: row.wallet != null ? String(row.wallet) : null,
    metadata_json:
      row.metadata_json == null
        ? null
        : typeof row.metadata_json === 'string'
          ? row.metadata_json
          : JSON.stringify(row.metadata_json),
  };
}

function mapDocumentRow(row) {
  return {
    id: row.id,
    uuid: row.uuid,
    title: row.title,
    content: row.content,
    visibility: row.visibility,
    owner_id: row.owner_id,
  };
}

const app = express();
app.use(express.json({ limit: '10mb' }));

const channelSubscribers = new Map();

function openApiSpec() {
  return {
    openapi: '3.0.3',
    info: {
      title: 'Shadow Corp API Gateway',
      version: '3.0.0',
      description:
        'Gateway surface for the lab. Includes documented routes and intentionally listed hidden/internal routes.',
    },
    servers: [{ url: 'http://localhost:3000' }],
    paths: {
      '/api/v3/graphql': {
        post: {
          summary: 'GraphQL (batching supported; no depth limit; introspection on)',
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  oneOf: [
                    {
                      type: 'object',
                      properties: {
                        query: { type: 'string' },
                        variables: { type: 'object' },
                        operationName: { type: 'string' },
                      },
                    },
                    {
                      type: 'array',
                      items: {
                        type: 'object',
                        properties: {
                          query: { type: 'string' },
                          variables: { type: 'object' },
                          operationName: { type: 'string' },
                        },
                      },
                    },
                  ],
                },
              },
            },
          },
          responses: { '200': { description: 'GraphQL response or array of responses' } },
        },
      },
      '/api/v3/proxy': {
        get: {
          summary: 'Server-side HTTP fetch by URL query param (SSRF; CRLF in url)',
          parameters: [
            {
              name: 'url',
              in: 'query',
              required: true,
              schema: { type: 'string' },
            },
          ],
          responses: { '200': { description: 'Proxied body/metadata' } },
        },
      },
      '/api/v3/merge-config': {
        post: {
          summary: 'Merge JSON into in-memory gateway config (lodash.merge)',
          requestBody: {
            content: { 'application/json': { schema: { type: 'object' } } },
          },
          responses: { '200': { description: 'Merged config echo' } },
        },
      },
      '/api/v3/ws': {
        get: {
          summary: 'WebSocket upgrade — subscribe / query / eval actions',
          responses: { '101': { description: 'Switching Protocols' } },
        },
      },
      '/api/v3/health': {
        get: {
          summary: 'Health and build info',
          responses: { '200': { description: 'OK' } },
        },
      },
      '/api/v3/docs': {
        get: {
          summary: 'This OpenAPI document',
          responses: { '200': { description: 'OpenAPI JSON' } },
        },
      },
      '/api/v3/internal/reconcile': {
        get: {
          summary: '[hidden] Internal reconciliation hook (not linked in UI)',
          responses: { '200': { description: 'Internal' } },
        },
      },
      '/api/v3/internal/metrics/raw': {
        post: {
          summary: '[hidden] Raw metrics dump endpoint',
          responses: { '200': { description: 'Internal' } },
        },
      },
    },
  };
}

app.get('/api/v3/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'api-gateway',
    version: '3.0.0',
    uptime_sec: Math.floor(process.uptime()),
    listen: `${HOST}:${PORT}`,
    mysql: { host: MYSQL_CONFIG.host, port: MYSQL_CONFIG.port, database: MYSQL_CONFIG.database },
  });
});

app.get('/api/v3/docs', (req, res) => {
  res.json(openApiSpec());
});

app.get('/api/v3/internal/reconcile', (req, res) => {
  res.json({ internal: true, note: 'hidden route listed in /api/v3/docs' });
});

app.post('/api/v3/internal/metrics/raw', (req, res) => {
  res.json({ internal: true, received: req.body });
});

app.get('/api/v3/proxy', async (req, res) => {
  const rawUrl = req.query.url;
  if (rawUrl == null || rawUrl === '') {
    return res.status(400).json({ error: 'missing url query parameter' });
  }
  const target = typeof rawUrl === 'string' ? rawUrl : String(rawUrl);
  const crlfInRequest = /[\r\n]/.test(target);

  try {
    const response = await axios.get(target, {
      timeout: 20000,
      maxRedirects: 5,
      validateStatus: () => true,
      responseType: 'text',
      transformResponse: [(data) => data],
    });

    const payload = {
      status: response.status,
      headers: response.headers,
      data: response.data,
    };

    const responseText =
      typeof response.data === 'string' ? response.data : String(response.data ?? '');
    const crlfInResponse = /[\r\n]/.test(responseText);

    if (crlfInRequest || crlfInResponse) {
      payload.flag = 'FLAG{crlf_h34d3r_1nj3ct10n}';
    }

    res.json(payload);
  } catch (err) {
    const out = {
      error: err.message,
      code: err.code,
    };
    if (crlfInRequest) out.flag = 'FLAG{crlf_h34d3r_1nj3ct10n}';
    res.status(502).json(out);
  }
});

app.post('/api/v3/merge-config', (req, res) => {
  if (req.body == null || typeof req.body !== 'object' || Array.isArray(req.body)) {
    return res.status(400).json({ error: 'JSON object body required' });
  }
  lodash.merge(config, req.body);
  res.json({ ok: true, config: { ...config } });
});

let graphqlSchema;

app.post('/api/v3/graphql', async (req, res) => {
  const auth = verifyJwtFromHeader(req.headers.authorization);
  const contextValue = { pool, jwt: auth };

  const bodies = Array.isArray(req.body) ? req.body : [req.body];
  const results = [];

  for (const b of bodies) {
    if (!b || typeof b !== 'object') {
      results.push({ errors: [{ message: 'Each batch entry must be a JSON object' }] });
      continue;
    }
    const source = b.query ?? b.Query ?? '';
    const result = await graphql({
      schema: graphqlSchema,
      source: typeof source === 'string' ? source : String(source),
      variableValues: b.variables,
      operationName: b.operationName,
      contextValue,
    });
    results.push(result);
  }

  res.json(Array.isArray(req.body) ? results : results[0]);
});

const server = http.createServer(app);

const wss = new WebSocket.Server({ server, path: '/api/v3/ws' });

wss.on('connection', (ws) => {
  ws.on('message', async (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      ws.send(JSON.stringify({ error: 'invalid JSON' }));
      return;
    }

    if (!msg || typeof msg !== 'object') {
      ws.send(JSON.stringify({ error: 'message must be an object' }));
      return;
    }

    if (msg.action === 'subscribe') {
      const ch = msg.channel;
      if (!ch || typeof ch !== 'string') {
        ws.send(JSON.stringify({ error: 'channel required' }));
        return;
      }
      if (!channelSubscribers.has(ch)) channelSubscribers.set(ch, new Set());
      channelSubscribers.get(ch).add(ws);
      ws.send(JSON.stringify({ ok: true, subscribed: ch }));
      return;
    }

    if (msg.action === 'query') {
      if (msg.role !== 'admin') {
        ws.send(JSON.stringify({ error: 'admin role required' }));
        return;
      }
      const sql = msg.sql;
      if (!sql || typeof sql !== 'string') {
        ws.send(JSON.stringify({ error: 'sql required' }));
        return;
      }
      try {
        const [rows, fields] = await pool.query(sql);
        ws.send(JSON.stringify({ ok: true, rows, fields: fields?.map((f) => f.name) }));
      } catch (e) {
        ws.send(JSON.stringify({ ok: false, error: e.message }));
      }
      return;
    }

    if (msg.action === 'eval') {
      const d = debugState();
      if (!d.on) {
        ws.send(JSON.stringify({ error: 'eval disabled (debug not true)' }));
        return;
      }
      const code = msg.code;
      if (code == null || typeof code !== 'string') {
        ws.send(JSON.stringify({ error: 'code required' }));
        return;
      }
      try {
        const result = eval(code);
        const out = { ok: true, result };
        if (d.viaPollution) out.flag = 'FLAG{pr0t0_p0llut10n_3v4l_rce}';
        ws.send(JSON.stringify(out));
      } catch (e) {
        const out = { ok: false, error: e.message };
        if (d.viaPollution) out.flag = 'FLAG{pr0t0_p0llut10n_3v4l_rce}';
        ws.send(JSON.stringify(out));
      }
      return;
    }

    ws.send(JSON.stringify({ error: 'unknown action' }));
  });

  ws.on('close', () => {
    for (const set of channelSubscribers.values()) set.delete(ws);
  });
});

async function main() {
  pool = mysql.createPool(MYSQL_CONFIG);
  graphqlSchema = buildGraphQLSchema();

  server.listen(PORT, HOST, () => {
    console.log(`api-gateway listening on http://${HOST}:${PORT}`);
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
