# eWPTX INSANE Lab - Shadow Corp

**Difficulty: INSANE** | 10 containers | 40+ vulnerabilities | 25+ flags | Multi-stage kill chains

This lab simulates a realistic enterprise microservice architecture with an Nginx reverse proxy, OAuth2/SAML SSO, GraphQL API gateway, internal microservices, Redis cache, and a HashiCorp Vault clone. Every flag requires chaining 2-5 vulnerabilities together. No single-shot exploits.

## Difficulty Comparison

| | Basic | Hard | **INSANE** |
|---|---|---|---|
| Containers | 4 | 7 | **10** |
| Flags | 13 | 20 | **25+** |
| Single-vuln flags | Yes | Some | **None** |
| HTTP Smuggling | No | No | **Yes (CL.TE)** |
| Cache Poisoning | No | No | **Yes (Nginx proxy cache)** |
| OAuth2 exploitation | No | No | **Yes (redirect_uri, client reg)** |
| SAML forgery | No | No | **Yes (unsigned assertions)** |
| XSLT Injection | No | No | **Yes (file read via document())** |
| CRLF Injection | No | No | **Yes (header injection)** |
| DNS Rebinding | No | No | **Yes (simulated)** |
| GraphQL Batching/DoS | No | No | **Yes (no depth limit)** |
| Prototype Pollution -> eval() RCE | No | Partial | **Full chain** |
| Network layers | 2 | 2 | **3 (frontend/dmz/backend)** |
| Vault simulation | No | No | **Full HashiCorp Vault API** |

## Architecture

```
                              INTERNET
                                 │
                          ┌──────▼──────┐
                          │   Nginx     │ ← HTTP Smuggling, Cache Poison, CORS
                          │   :80       │
                          └──┬───┬───┬──┘
              ┌──────────────┘   │   └──────────────┐
              ▼                  ▼                   ▼
     ┌──────────-──┐    ┌─────────────┐    ┌──────────────┐
     │  webapp     │    │ api-gateway │    │  auth-svc    │
     │  :8080      │    │  :3000      │    │  :9000       │
     │  (Flask)    │    │  (Node.js)  │    │  (Flask)     │
     │             │    │  GraphQL    │    │  OAuth2/SAML │
     └──────┬──────┘    └──────┬──────┘    └──────┬───────┘
            │                  │                   │
    ════════╪══════════════════╪═══════════════════╪════════
    ║                    DMZ NETWORK                       ║
    ║                         │                            ║
    ║    ┌─────────┐   ┌──────▼──────┐   ┌─────────┐       ║
    ║    │ MySQL   │   │    Redis    │   │ MongoDB │       ║
    ║    │  (db)   │   │   (cache)   │   │         │       ║
    ║    └─────────┘   └─────────────┘   └─────────┘       ║
    ║                                                      ║
    ║    ┌────────────-──┐  ┌─────────────┐                ║
    ║    │ pdf-service   │  │ webhook-svc │                ║
    ║    │  :8888        │  │  :6666      │                ║
    ║    └───────┬───────┘  └──────┬──────┘                ║
    ║            │                 │                       ║
    ║       ┌────▼─────────────────▼────┐                  ║
    ║       │    internal-vault         │ ← FINAL TARGET   ║
    ║       │    :7777                  │                  ║
    ║       │    (All secrets here)     │                  ║
    ║       └───────────────────────────┘                  ║
    ║                BACKEND NETWORK (isolated)            ║
    ═══════════════════════════════════════════════════════
```

## Quick Start

```bash
cd ewptx-lab-insane

# Install Docker if needed (Kali)
sudo apt update && sudo apt install -y docker.io docker-compose
sudo systemctl enable docker --now

# Build and launch all 10 containers
sudo docker-compose up --build -d

# Wait ~60 seconds for MySQL + MongoDB + Redis
# Access points:
#   Via Nginx:     http://localhost        (port 80)
#   Direct Web:    http://localhost:8080
#   API Gateway:   http://localhost:3000
#   Auth Service:  http://localhost:9000
#   WebSocket:     ws://localhost:3000/api/v3/ws
```

### Test Credentials
| Username | Password | Role |
|----------|----------|------|
| shadow_root | shadowroot2024! | superadmin |
| admin_ops | adminpass2024 | admin |
| dev_user | devpass123 | editor |
| analyst | analyst2024 | user |
| guest_demo | guest | user |

---

## Kill Chains (Every flag requires chaining)

### CHAIN 1: Recon -> OAuth -> Impersonation -> Vault (5 steps)
1. Discover `/.env` -> find JWT secret, internal hostnames, vault token
2. Discover `/oauth/` endpoints via `/.well-known/openid-configuration`
3. Register malicious OAuth client via `POST /oauth/register` -> steal auth codes
4. Use impersonation endpoint with discovered admin token
5. Access vault secrets via forged admin token
**Flags**: `FLAG{0auth_cl13nt_r3g1str4t10n}`, `FLAG{1mp3rs0n4t10n_4tt4ck}`

### CHAIN 2: Cache Poisoning -> XSS -> Session Hijack (4 steps)
1. Send request to `/static/js/config.js` with `X-Forwarded-Host: evil.com`
2. Nginx caches the response with evil.com URLs
3. Next user loads the poisoned config.js -> their browser makes requests to evil.com
4. Steal session tokens via the poisoned JavaScript
**Flag**: `FLAG{c4ch3_p01s0n1ng_k3y_l34k}` (from MongoDB cache)

### CHAIN 3: SQLi -> JWT Forge -> GraphQL -> Vault Breach (5 steps)
1. SQLi on `/search` (bypass triple-encoding WAF) -> extract secrets_vault
2. Get JWT HMAC secret from secrets
3. Forge superadmin JWT token
4. GraphQL introspection -> batch query to dump all secrets
5. Use vault token from secrets to access internal-vault API
**Flags**: `FLAG{v4ult_d33p_ch41n_br34ch}`, `FLAG{gr4phql_b4tch1ng_d3pth_4bus3}`

### CHAIN 4: SSRF via PDF Service -> Vault Emergency Access (4 steps)
1. `POST /generate-pdf` with URL `http://internal-vault:7777/admin/emergency-access`
2. PDF service makes the request with `X-Internal-Service: pdf-generator` header
3. Vault grants emergency access because the request comes from a trusted service
4. All secrets returned including master keys and flags
**Flags**: `FLAG{pdf_ssrf_1nt3rn4l_n3tw0rk}`, `FLAG{3m3rg3ncy_4cc3ss_v14_ssrf_ch41n}`

### CHAIN 5: Prototype Pollution -> eval() RCE (3 steps)
1. `POST /api/v3/merge-config` with `{"__proto__": {"debug": true}}`
2. Object.prototype now has `debug: true`
3. WebSocket `{"action": "eval", "code": "process.env"}` now executes
**Flag**: `FLAG{pr0t0_p0llut10n_3v4l_rce}`

### CHAIN 6: Webhook Stored SSRF -> DNS Rebinding -> Vault (4 steps)
1. Create webhook with internal URL pointing to vault
2. Trigger webhook test -> webhook-svc makes request to internal-vault
3. Use DNS rebinding to bypass hostname checks
4. Access vault credentials endpoint
**Flags**: `FLAG{dns_r3b1nd1ng_1nt3rn4l}`, `FLAG{w3bh00k_2_v4ult_ch41n}`

### CHAIN 7: OAuth redirect_uri bypass -> Token Theft (3 steps)
1. Find OAuth client with loose redirect_uri validation (startsWith check)
2. Craft authorize URL: `redirect_uri=http://localhost:9999/callback.evil.com`
3. Steal authorization code via open redirect to attacker server
**Flag**: `FLAG{04uth_r3d1r3ct_ur1_byp4ss}`

### CHAIN 8: SAML Assertion Forgery -> Superadmin (2 steps)
1. Craft SAML XML response with `<NameID>shadow_root</NameID>` and `<Attribute Name="Role">superadmin</Attribute>`
2. Base64 encode and POST to `/saml/acs` -> get superadmin session
**Flag**: `FLAG{s4ml_4ss3rt10n_f0rg3ry}`

### CHAIN 9: XSLT Injection -> Internal File Read (2 steps)
1. Craft XSLT with `document('/flag.txt')` or `document('/etc/shadow_flag')`
2. Submit via `/render-xslt` -> XSLT processor reads local files
**Flag**: `FLAG{xslt_1nj3ct10n_f1l3_r34d}`

### CHAIN 10: CRLF + HTTP Smuggling -> Request Hijack (4 steps)
1. Use `/api/v3/proxy?url=http://...%0d%0aInjected-Header: value` for CRLF
2. Exploit CL.TE smuggling via Nginx -> backend disagreement
3. Smuggle a request that accesses admin endpoints
4. Hijack another user's response
**Flag**: `FLAG{crlf_h34d3r_1nj3ct10n}`

---

## All Challenges by Category

### Infrastructure & Recon
| # | Challenge | Target | Difficulty |
|---|-----------|--------|-----------|
| 1 | .env / robots.txt disclosure | webapp :8080 | Easy |
| 2 | OpenID / SAML metadata discovery | auth-svc :9000 | Easy |
| 3 | GraphQL introspection + OpenAPI | api-gateway :3000 | Medium |
| 4 | Nginx status info leak | :80/nginx-status | Easy |
| 5 | Redis cache content leak | /admin/cache (needs JWT) | Medium |

### Authentication & Authorization
| # | Challenge | Target | Difficulty |
|---|-----------|--------|-----------|
| 6 | OAuth2 redirect_uri bypass | /oauth/authorize | Hard |
| 7 | OAuth2 dynamic client registration | /oauth/register | Medium |
| 8 | SAML assertion forgery (no sig verify) | /saml/acs | Hard |
| 9 | JWT forging (HMAC secret in .env) | All services | Medium |
| 10 | Admin impersonation via header | /auth/impersonate | Medium |
| 11 | Document IDOR via predictable UUID | /documents/<uuid> | Medium |

### Injection
| # | Challenge | Target | Difficulty |
|---|-----------|--------|-----------|
| 12 | SQLi with triple-encoding WAF bypass | /search | Very Hard |
| 13 | XSLT Injection (file read) | /render-xslt | Hard |
| 14 | GraphQL batch query abuse | /api/v3/graphql | Hard |
| 15 | CRLF header injection | /api/v3/proxy | Hard |
| 16 | Prototype pollution -> eval RCE | /api/v3/merge-config + WS | Very Hard |
| 17 | WebSocket SQL injection | ws://:3000/api/v3/ws | Hard |

### Server-Side Attacks
| # | Challenge | Target | Difficulty |
|---|-----------|--------|-----------|
| 18 | SSRF via PDF service | /generate-pdf -> pdf-svc | Hard |
| 19 | SSRF via stored webhook URL | /webhooks/<id>/test | Hard |
| 20 | DNS rebinding (simulated) | webhook-svc/dns-lookup | Very Hard |
| 21 | PDF HTML render SSRF chain | pdf-svc /render | Very Hard |

### Cache & Proxy Attacks
| # | Challenge | Target | Difficulty |
|---|-----------|--------|-----------|
| 22 | Cache poisoning via X-Forwarded-Host | /static/js/config.js via :80 | Very Hard |
| 23 | HTTP Request Smuggling (CL.TE) | :80 via Nginx | INSANE |
| 24 | CORS misconfiguration exploitation | :80 (reflects Origin) | Hard |

### Final Targets
| # | Challenge | Target | Difficulty |
|---|-----------|--------|-----------|
| 25 | Vault emergency access via SSRF | internal-vault :7777 | INSANE |
| 26 | Full vault breach (all secrets) | internal-vault /v1/secret/list | INSANE |

---

## Flag Summary

<details>
<summary>Click to reveal all 25 flags (MASSIVE SPOILERS)</summary>

| # | Flag | Chain Required |
|---|------|---------------|
| 1 | `FLAG{sh4d0w_3nv_l34k}` | Recon |
| 2 | `FLAG{r0b0ts_1nt3rn4l_m4p}` | Recon |
| 3 | `FLAG{d0c_1d0r_uuid_pr3d1ct10n}` | JWT forge + UUID enum |
| 4 | `FLAG{c4ch3_p01s0n1ng_k3y_l34k}` | Cache poison + MongoDB |
| 5 | `FLAG{04uth_r3d1r3ct_ur1_byp4ss}` | OAuth redirect_uri bypass |
| 6 | `FLAG{0auth_cl13nt_r3g1str4t10n}` | Dynamic client registration |
| 7 | `FLAG{s4ml_4ss3rt10n_f0rg3ry}` | SAML XML forgery |
| 8 | `FLAG{1mp3rs0n4t10n_4tt4ck}` | Header injection + impersonate |
| 9 | `FLAG{xslt_1nj3ct10n_f1l3_r34d}` | XSLT document() function |
| 10 | `FLAG{lf1_1ns4n3_byp4ss}` | XSLT/LFI to /etc/shadow_flag |
| 11 | `FLAG{gr4phql_b4tch1ng_d3pth_4bus3}` | GraphQL introspection + batch |
| 12 | `FLAG{crlf_h34d3r_1nj3ct10n}` | CRLF in proxy URL |
| 13 | `FLAG{pr0t0_p0llut10n_3v4l_rce}` | Proto pollution -> eval chain |
| 14 | `FLAG{pdf_ssrf_1nt3rn4l_n3tw0rk}` | PDF service SSRF |
| 15 | `FLAG{html_2_pdf_ssrf_ch41n}` | HTML render SSRF |
| 16 | `FLAG{dns_r3b1nd1ng_1nt3rn4l}` | DNS rebinding |
| 17 | `FLAG{w3bh00k_2_v4ult_ch41n}` | Webhook -> vault chain |
| 18 | `FLAG{s3ss10n_f1x4t10n_h1j4ck}` | MongoDB session data |
| 19 | `FLAG{v4ult_t0k3n_l00kup_s3lf}` | Vault token lookup |
| 20 | `FLAG{v4ult_s3cr3t_l1st_4cc3ss}` | Vault secret listing |
| 21 | `FLAG{v4ult_d33p_ch41n_br34ch}` | Full vault data access |
| 22 | `FLAG{3m3rg3ncy_4cc3ss_v14_ssrf_ch41n}` | Emergency access via SSRF |
| 23 | `FLAG{full_k1ll_ch41n_c0mpl3t3}` | All chains completed |
| 24 | `FLAG{1ns4n3_v4ult_ult1m4t3_br34ch}` | Ultimate vault breach |
| 25 | `FLAG{p4ssw0rd_v4ult_br34ch}` | Password vault in MySQL |

</details>

---

## Tools Required

| Tool | Purpose |
|------|---------|
| **Burp Suite Pro** | HTTP smuggling, cache poisoning, repeater |
| **sqlmap** | SQLi with custom tamper scripts |
| **jwt_tool** | JWT forging and analysis |
| **GraphQLmap / InQL** | GraphQL introspection and exploitation |
| **wscat** | WebSocket testing |
| **curl** | Manual HTTP, CRLF testing, race conditions |
| **Python** | Custom exploit chains, SAML forgery, pickle, XSLT |
| **ffuf** | Fuzzing endpoints and parameters |
| **Postman** | OAuth2 flow testing |
| **Wireshark** | HTTP smuggling analysis |
| **nuclei** | Automated vuln scanning (for initial recon) |

---

## Recommended Attack Order

1. **Full recon** - Map all services via ports 80, 8080, 3000, 9000
2. **Grab low-hanging fruit** - .env, robots.txt, OpenAPI, GraphQL introspection
3. **Forge JWT** - Once you have the HMAC secret, forge admin tokens
4. **OAuth exploitation** - redirect_uri bypass, client registration
5. **SAML forgery** - Craft unsigned assertion for superadmin
6. **SQLi chain** - Triple-encoding WAF bypass -> extract all secrets
7. **XSLT injection** - Read internal files
8. **GraphQL deep queries** - Dump all data via batching
9. **SSRF chains** - PDF service -> vault, webhook -> vault
10. **Prototype pollution** - Enable debug -> eval RCE
11. **HTTP smuggling** - CL.TE via Nginx (hardest)
12. **Cache poisoning** - Poison static JS via X-Forwarded-Host
13. **Full kill chain** - Combine everything to get ALL vault secrets

**If you can clear all 25 flags in this lab, you will DESTROY the eWPTX exam.**
