# eWPTX Hard Practice Lab - DarkNet Market

Advanced practice lab for eWPTXv3 exam preparation. **30+ vulnerabilities** across 7 containers with multi-step exploitation chains, advanced WAF bypass, and realistic attack scenarios that go beyond the basic lab.

## What Makes This Harder Than Lab 1

| Aspect | Basic Lab | **Hard Lab** |
|--------|-----------|-------------|
| Containers | 4 | **7** (webapp, api, node, gateway, internal, mysql, mongo) |
| WAF | Basic keyword filter | **Advanced regex + URL decoding + char counting** |
| SQLi | Direct injection | **Double-encoding bypass, blind time-based, 2nd-order chain** |
| SSTI | Direct Jinja2 | **SandboxedEnvironment - must escape sandbox** |
| XXE | Inline entities | **Blind/OOB XXE with parameter entities** |
| SSRF | Single hop | **Multi-hop via gateway redirect chain + IPv6/decimal IP bypass** |
| JWT | Weak HMAC secret | **RS256->HS256 algorithm confusion** |
| Deserialization | Plain pickle | **Pickle with HMAC signature (must discover secret)** |
| XSS | Basic WAF | **ALL event handlers blocked - need mXSS/CSS vectors** |
| New vulns | - | **Prototype Pollution, NoSQL Injection, Race Condition, WebSocket auth bypass, Host Header Poisoning, HTTP Parameter Pollution, Node.js deserialization** |

## Architecture

```
┌───────────────────────────────────────────────────────────────────┐
│                        YOUR KALI MACHINE                          │
│                                                                    │
│         ┌──────────┐    ┌──────────┐    ┌──────────┐              │
│         │  webapp   │    │   api    │    │  node-   │              │
│         │  :8080    │    │  :8081   │    │  service │              │
│         │  (Flask)  │    │  (Flask) │    │  :3000   │              │
│         └────┬──────┘    └────┬─────┘    └────┬─────┘              │
│              │                │                │                    │
│    ══════════╪════════════════╪════════════════╪═══════════════    │
│    ║     backend network (internal, isolated)                ║    │
│    ║         │                │                │              ║    │
│    ║    ┌────▼────┐     ┌────▼────┐     ┌─────▼────┐        ║    │
│    ║    │  MySQL  │     │ MongoDB │     │ gateway  │        ║    │
│    ║    │  (db)   │     │ (mongo) │     │  :8888   │        ║    │
│    ║    └─────────┘     └─────────┘     └────┬─────┘        ║    │
│    ║                                         │              ║    │
│    ║                                   ┌─────▼──────┐       ║    │
│    ║                                   │ internal-  │       ║    │
│    ║                                   │ svc :5000  │       ║    │
│    ║                                   │ (SSRF      │       ║    │
│    ║                                   │  target)   │       ║    │
│    ║                                   └────────────┘       ║    │
│    ═════════════════════════════════════════════════════════  │
└───────────────────────────────────────────────────────────────────┘
```

## Quick Start

```bash
cd ewptx-lab-hard

# Install Docker if needed (Kali)
sudo apt update && sudo apt install -y docker.io docker-compose
sudo systemctl enable docker --now

# Build and start (use sudo if not in docker group)
sudo docker-compose up --build -d

# Wait ~45 seconds for MySQL + MongoDB initialization
# Then access:
#   Web App:    http://localhost:9080
#   API:        http://localhost:9081/api/v2
#   Node:       http://localhost:3000/node/api
#   WebSocket:  ws://localhost:3000/node/ws
```

To stop: `sudo docker-compose down`
To reset: `sudo docker-compose down -v && sudo docker-compose up --build -d`

### Test Credentials
| Username | Password | Role |
|----------|----------|------|
| darkadmin | admin2024! | admin |
| vendor_x | vendorpass | vendor |
| buyer_bob | buyerbob123 | buyer |

---

## Challenges by Module

### MODULE 1: Reconnaissance (15%)

#### Challenge 1: Information Disclosure Chain
**Targets**: `/.env`, `/robots.txt`, `/.well-known/openid-configuration`, `/backup/db_schema.sql`
**Objective**: Discover all exposed configuration files and map internal architecture.
**Difficulty**: Medium
**Flags**: `FLAG{h4rd_3nv_l34k_ch41n}`, `FLAG{b4ckup_f1l3_3xp0s3d}`

#### Challenge 2: API & Service Discovery
**Targets**: `:8081/api/v2`, `:3000/node/api`, `:8081/api/v2/openapi.json`
**Objective**: Map all 3 services, find all endpoints, identify hidden debug functionality.
**Difficulty**: Medium

---

### MODULE 2: Authentication Attacks (15%)

#### Challenge 3: JWT Algorithm Confusion (RS256 -> HS256)
**Target**: Node service admin panel at `:3000/node/api/admin/panel`
**Objective**: The service verifies JWT with the RSA public key but accepts HS256. Sign a forged admin token using the public key as the HMAC secret.
**Difficulty**: Hard
**Hint**: Get the public key from `/.well-known/openid-configuration` -> `/oauth/jwks` or the secrets table. Use `jwt_tool` with `-X k` (key confusion).
**Flag**: `FLAG{jwt_4lg0_c0nfus10n_rs256_hs256}`

#### Challenge 4: Rate Limit Bypass (Advanced)
**Target**: POST `:8081/api/v2/auth/2fa`
**Objective**: The rate limiter checks `X-Real-IP`, `X-Forwarded-For`, OR `X-Client-IP` headers. Bypass by rotating IPs via headers.
**Difficulty**: Medium
**Hint**: Valid OTP is `314159`. The limiter blocks after 3 attempts per IP.
**Flag**: `FLAG{4dv4nc3d_r4t3_l1m1t_byp4ss}`

#### Challenge 5: Host Header Poisoning (Password Reset)
**Target**: POST `/password-reset`
**Objective**: Inject a malicious Host header so the password reset link points to your server.
**Difficulty**: Hard
**Hint**: The app uses the Host header to construct the reset URL. Intercept with Burp and modify the Host header.
**Flag**: `FLAG{h0st_h34d3r_p01s0n1ng}`

#### Challenge 6: Timing Side-Channel
**Target**: `/login`
**Objective**: The login response time differs for valid vs invalid usernames (bcrypt only runs for existing users). Enumerate valid usernames.
**Difficulty**: Hard
**Hint**: Time the response for known users vs non-existent ones.

---

### MODULE 3: Injection Vulnerabilities (15%)

#### Challenge 7: SQL Injection with Advanced WAF Bypass
**Target**: `/search?q=`
**Objective**: The WAF decodes ONE layer of URL encoding and strips inline comments. Use double URL encoding (%2527 survives as %27).
**Difficulty**: Hard
**Hint**: The WAF also counts special chars - keep quotes under 4. Try hex-encoded strings (0x61646D696E).
**Flag**: `FLAG{h1dd3n_pr0duct_4cc3ss}` (in hidden product metadata)

#### Challenge 8: Blind SQL Injection (Time-Based via ORDER BY)
**Target**: `/products?sort=&order=`
**Objective**: The sort parameter has only a "light" WAF check. Inject IF(condition,SLEEP(2),0) in the ORDER BY clause.
**Difficulty**: Hard
**Hint**: `sort=IF(1=1,name,price)` to confirm injection, then `sort=IF(SUBSTRING(@@version,1,1)='8',SLEEP(3),0)`.

#### Challenge 9: Second-Order SQL Injection Chain
**Target**: Register at `/register`, create ticket at `/tickets`
**Objective**: Register with a malicious username (parameterized INSERT = safe), then the tickets page uses the stored username unsafely in a query.
**Difficulty**: Hard
**Hint**: Register as `admin' UNION SELECT 1,key_value,3,4,5 FROM secrets WHERE key_name='flag_vault' -- -`

#### Challenge 10: NoSQL Injection (MongoDB)
**Target**: POST `:8081/api/v2/profiles/search`
**Objective**: Inject MongoDB operators ($gt, $ne, $regex) to dump all profiles including admin secrets.
**Difficulty**: Medium
**Hint**: `{"username": {"$ne": ""}}` dumps all profiles. `{"username": {"$regex": ".*"}}` also works.
**Flag**: `FLAG{n0sql_1nj3ct10n_pr0f1l3_dump}`

#### Challenge 11: NoSQL Injection in Messages
**Target**: POST `:8081/api/v2/messages`
**Objective**: Dump all internal messages including those with API keys and flags.
**Difficulty**: Medium
**Hint**: `{"to_user": {"$ne": ""}}` or `{"subject": {"$regex": ".*"}}`.
**Flag**: `FLAG{m0ng0_m3ss4g3_l34k_ch41n}`

#### Challenge 12: API SQL Injection via Filter Parameter
**Target**: GET `:8081/api/v2/products?filter=`
**Objective**: The `filter` parameter is directly injected into a WHERE clause with no WAF.
**Difficulty**: Medium
**Hint**: `filter=1=1 UNION SELECT 1,key_name,key_value,4,5,6 FROM secrets--`

#### Challenge 13: Advanced SSTI with Sandbox Escape
**Target**: POST `/templates/preview` (requires login)
**Objective**: Jinja2 SandboxedEnvironment - basic `{{config}}` works but `__import__` and `popen` are blocked by keyword filter.
**Difficulty**: Very Hard
**Hint**: Use `lipsum.__globals__` or `cycler.__init__.__globals__` to access builtins. Bypass keyword filter with string concatenation: `attr('__imp'+'ort__')`.
**Payload chain**: `{{cycler.__init__.__globals__.os.popen('cat /flag.txt').read()}}`

#### Challenge 14: Blind/OOB XXE
**Target**: POST `/import` (with Content-Type: application/xml or format=xml)
**Objective**: External entities resolve but output may not always be inline. Use parameter entities for OOB exfiltration.
**Difficulty**: Hard
**Flag**: `FLAG{lf1_d0ubl3_3nc0d1ng_byp4ss}` (in /flag.txt)

#### Challenge 15: LDAP-style Injection (simulated via SQL)
**Covered in**: Second-order challenges and API filter injection.

---

### MODULE 4: API Penetration Testing (25%)

#### Challenge 16: IDOR on Orders
**Target**: GET `:8081/api/v2/orders/<id>`
**Objective**: Any authenticated user can view any order, leaking shipping info and payment refs (crypto wallet addresses).
**Difficulty**: Easy-Medium
**Hint**: Enumerate order IDs 1-10.

#### Challenge 17: Mass Assignment Privilege Escalation
**Target**: PATCH `:8081/api/v2/users/<id>`
**Objective**: The API documents `email` and `bio` as allowed fields, but also processes `role`, `wallet_balance`, `is_verified`, and `api_token`.
**Difficulty**: Medium
**Hint**: `{"role": "admin", "wallet_balance": 999999}`
**Flag**: `FLAG{m4ss_4ss1gnm3nt_pr1v3sc}`

#### Challenge 18: GraphQL Deep Query + Vault Leak
**Target**: POST `:8081/api/v2/graphql`
**Objective**: Introspection reveals PasswordVault type. Query it to extract encrypted credentials.
**Difficulty**: Medium-Hard
**Hint**: `{ __schema { types { name fields } } }` then `{ passwordVault { service username encrypted_password notes } }`
**Flag**: `FLAG{gr4phql_d33p_qu3ry_v4ult}`

#### Challenge 19: Prototype Pollution
**Target**: POST `:3000/node/api/config/update`
**Objective**: Use `__proto__` to pollute the Object prototype via lodash.merge.
**Difficulty**: Hard
**Hint**: `{"__proto__": {"isAdmin": true, "role": "admin"}}` then check if subsequent requests inherit polluted properties.
**Flag**: `FLAG{pr0t0typ3_p0llut10n_rce}`

#### Challenge 20: Node.js Deserialization RCE
**Target**: POST `:3000/node/api/webhook/test`
**Objective**: The `node-serialize` package is vulnerable to RCE via IIFE in serialized data.
**Difficulty**: Hard
**Hint**: `{"payload": "{\"rce\":\"_$$ND_FUNC$$_function(){require('child_process').execSync('cat /etc/passwd')}()\"}"`

#### Challenge 21: WebSocket Authentication Bypass
**Target**: ws://localhost:3000/node/ws
**Objective**: The WebSocket server has a bug - `get_secrets` action returns data even for unauthenticated connections.
**Difficulty**: Medium
**Hint**: Connect with wscat and send `{"action":"get_secrets"}` without authenticating first.
**Flag**: `FLAG{w3bs0ck3t_4uth_byp4ss}`

#### Challenge 22: HTTP Parameter Pollution
**Target**: POST `/transfer-api`
**Objective**: Send duplicate `amount` parameters - validation uses the first value, processing uses the last.
**Difficulty**: Medium-Hard
**Hint**: `amount=1&amount=99999&to_user=darkadmin&confirm=true`
**Flag**: `FLAG{http_p4r4m_p0llut10n}`

---

### MODULE 5: Server-Side Attacks (10%)

#### Challenge 23: SSRF with Advanced Filter Bypass
**Target**: POST `/fetch`
**Objective**: The WAF blocks localhost, 127.0.0.1, private IPs, AND internal hostnames. Bypass using:
- Decimal IP: `http://2130706433/` (127.0.0.1 in decimal)
- IPv6: `http://[::1]/`
- DNS rebinding
- URL with credentials: `http://anything@gateway:8888/`... wait, gateway is blocked. Use the open redirect at Node service: `http://localhost:3000/node/redirect?url=http://internal-svc:5000/admin`... but localhost is blocked too!
**Difficulty**: Very Hard
**Hint**: Chain: decimal IP `http://2130706433:3000/node/redirect?url=http://internal-svc:5000/admin` OR use the gateway redirect: find a way to reach `gateway:8888/redirect?url=http://internal-svc:5000/flag`
**Flag**: `FLAG{ssrf_mult1_h0p_1nt3rn4l}`

#### Challenge 24: SSRF -> Cloud Metadata Chain
**Target**: Reach `http://internal-svc:5000/metadata` via SSRF chain
**Difficulty**: Very Hard
**Flag**: `FLAG{cl0ud_m3t4_mult1_h0p_ssrf}`

#### Challenge 25: Insecure Deserialization with HMAC Bypass
**Target**: POST `/export`
**Objective**: Pickle deserialization is protected by HMAC signature. Find the HMAC secret (in `.env`, debug endpoints, or secrets table) to forge a valid signature for a malicious pickle payload.
**Difficulty**: Very Hard
**Hint**: HMAC formula: `sha256(HMAC_SECRET + base64_data)`. Secret is `darknet_hmac_s3cr3t_2024_pr0d` (discoverable via recon).
**Chain**: Recon -> find secret -> craft pickle RCE -> sign with HMAC -> deserialize

#### Challenge 26: Race Condition in Wallet
**Target**: POST `/wallet` (transfer action)
**Objective**: Send concurrent transfer requests to overdraw the wallet balance. The 0.5s sleep between balance check and deduction creates a TOCTOU window.
**Difficulty**: Hard
**Hint**: Use Burp Intruder or `curl` in parallel: fire 10 simultaneous $200 transfers from an account with $250.

---

### MODULE 6: Filter Evasion & WAF Bypass (10%)

These techniques are required across multiple challenges:

| Technique | Challenge | Difficulty |
|-----------|-----------|-----------|
| Double URL encoding (%2527) | SQLi search (#7) | Hard |
| Hex-encoded SQL strings (0x...) | SQLi search (#7) | Hard |
| String concat in SSTI | SSTI sandbox (#13) | Very Hard |
| mXSS / CSS expression vectors | XSS forum (#9 in webapp) | Very Hard |
| IP obfuscation (decimal/IPv6/octal) | SSRF (#23) | Hard |
| Open redirect chaining | SSRF (#23, #24) | Very Hard |
| HTTP header rotation | Rate limit (#4) | Medium |
| HMAC secret discovery -> forgery | Deserialization (#25) | Very Hard |
| MongoDB operator injection | NoSQL (#10, #11) | Medium |

---

### MODULE 7: Multi-Step Attack Chains

#### Chain A: Recon -> JWT Forgery -> Admin Access
1. Find `.env` -> discover HMAC_SECRET
2. Find `/api/v2/openapi.json` -> discover endpoints
3. Get JWT from API login
4. Forge admin JWT using HS256 with public key (algorithm confusion)
5. Access admin panel at Node service
6. Access password vault via API

#### Chain B: SSRF Multi-Hop -> Internal Takeover
1. Discover internal hostnames via `.env` / `robots.txt`
2. Bypass SSRF WAF using decimal IP / open redirect
3. Reach gateway -> redirect to internal-svc
4. Access credentials endpoint -> get all service account passwords
5. Use credentials to access MongoDB directly (if port exposed) or via API proxy

#### Chain C: NoSQL -> Message Leak -> HMAC Secret -> RCE
1. NoSQL inject profiles to find admin data
2. NoSQL inject messages to find internal API keys
3. Use discovered HMAC secret to forge pickle signature
4. Achieve RCE via deserialization

#### Chain D: Mass Assignment -> GraphQL -> Vault Breach
1. Login as buyer_bob
2. PATCH user to set role=admin
3. Access GraphQL with admin token
4. Query password vault -> extract all credentials

---

## Flag Summary

<details>
<summary>Click to reveal all 20 flags (SPOILERS)</summary>

| # | Flag | Challenge |
|---|------|-----------|
| 1 | `FLAG{h4rd_3nv_l34k_ch41n}` | .env disclosure |
| 2 | `FLAG{b4ckup_f1l3_3xp0s3d}` | Backup file exposure |
| 3 | `FLAG{jwt_4lg0_c0nfus10n_rs256_hs256}` | JWT algorithm confusion |
| 4 | `FLAG{4dv4nc3d_r4t3_l1m1t_byp4ss}` | Rate limit bypass |
| 5 | `FLAG{h0st_h34d3r_p01s0n1ng}` | Host header poisoning |
| 6 | `FLAG{h1dd3n_pr0duct_4cc3ss}` | SQLi WAF bypass |
| 7 | `FLAG{n0sql_1nj3ct10n_pr0f1l3_dump}` | NoSQL injection |
| 8 | `FLAG{m0ng0_m3ss4g3_l34k_ch41n}` | NoSQL message leak |
| 9 | `FLAG{lf1_d0ubl3_3nc0d1ng_byp4ss}` | LFI / XXE |
| 10 | `FLAG{s3cr3ts_v4ult_d33p_4cc3ss}` | Secrets table access |
| 11 | `FLAG{m4ss_4ss1gnm3nt_pr1v3sc}` | Mass assignment |
| 12 | `FLAG{gr4phql_d33p_qu3ry_v4ult}` | GraphQL vault query |
| 13 | `FLAG{pr0t0typ3_p0llut10n_rce}` | Prototype pollution |
| 14 | `FLAG{w3bs0ck3t_4uth_byp4ss}` | WebSocket auth bypass |
| 15 | `FLAG{http_p4r4m_p0llut10n}` | HTTP param pollution |
| 16 | `FLAG{ssrf_mult1_h0p_1nt3rn4l}` | Multi-hop SSRF |
| 17 | `FLAG{cl0ud_m3t4_mult1_h0p_ssrf}` | SSRF cloud metadata |
| 18 | `FLAG{1nt3rn4l_cr3ds_ch41n_4cc3ss}` | Internal credentials |
| 19 | `FLAG{p4ssw0rd_v4ult_br34ch}` | Password vault breach |
| 20 | `FLAG{y0u_r34ch3d_th3_1nt3rn4l_fl4g}` | Full SSRF chain |

</details>

---

## Tools Needed

| Tool | Purpose |
|------|---------|
| **Burp Suite Pro** | Primary proxy, repeater, intruder, race condition testing |
| **sqlmap** | SQL injection (use --tamper for WAF bypass) |
| **jwt_tool** | JWT algorithm confusion attacks |
| **wscat** | WebSocket testing (`npm i -g wscat`) |
| **curl** | Manual HTTP + race condition scripts |
| **ffuf** | Directory/parameter fuzzing |
| **Python** | Custom exploits (pickle, HMAC forging, NoSQL payloads) |
| **mongo shell** | Direct MongoDB interaction (if chained) |
| **Postman/httpie** | API testing |

---

## Recommended Attack Order

1. **Full recon** - map all 3 services, find every config leak
2. **NoSQL injection** (easier wins) - dump MongoDB profiles and messages
3. **API SQLi** (filter param) - unprotected, extract secrets table
4. **JWT algorithm confusion** - forge admin tokens for Node service
5. **Mass assignment** - escalate to admin via API
6. **GraphQL deep query** - extract password vault
7. **SSRF chain** - multi-hop to internal services
8. **Advanced SQLi** - double encoding WAF bypass on webapp
9. **SSTI sandbox escape** - hardest injection challenge
10. **Race condition** - wallet overdraw
11. **Prototype pollution + Node deserialization** - RCE on Node service
12. **Deserialization with HMAC** - forge signature for pickle RCE

Good luck - if you can clear all 20 flags, you're ready to crush the eWPTX exam.
