# eWPTX Practice Lab - eCorp Shop

A comprehensive Docker-based practice lab designed to simulate the eWPTXv3 (eLearnSecurity Web Application Penetration Testing eXtreme) exam environment. Contains **20+ intentional vulnerabilities** across all exam modules.

## Architecture

```
┌──────────────────────────────────────────────────────┐
│                    YOUR KALI MACHINE                  │
│                                                       │
│    Burp Suite / OWASP ZAP / sqlmap / curl             │
│         │                    │                        │
│         ▼                    ▼                        │
│   ┌──────────┐        ┌──────────┐                   │
│   │  webapp   │        │  api     │                   │
│   │ :8080     │        │  :8081   │                   │
│   │ (Flask)   │        │  (Flask) │                   │
│   └────┬─────┘        └────┬─────┘                   │
│        │                   │                          │
│        │    backend network (internal)                │
│        │         │         │                          │
│   ┌────▼─────────▼────┐  ┌▼───────────┐             │
│   │   MySQL (db)      │  │ internal-api│             │
│   │   :3306           │  │ :5000       │             │
│   │                   │  │ (NOT exposed│             │
│   └───────────────────┘  │  to host)   │             │
│                          └─────────────┘             │
└──────────────────────────────────────────────────────┘
```

## Quick Start

```bash
cd ewptx-lab
docker compose up --build -d
```

Wait ~30 seconds for MySQL to initialize, then access:
- **Main Web App**: http://localhost:9080
- **REST API**: http://localhost:9081/api/v1
- **Internal Service**: Not directly accessible (SSRF target)

To stop:
```bash
docker compose down
```

To reset everything (fresh DB):
```bash
docker compose down -v && docker compose up --build -d
```

---

## eWPTXv3 Exam Module Mapping

| # | Exam Module | Weight | Challenges in Lab |
|---|------------|--------|------------------|
| 1 | Web App Recon | 15% | Challenges 1-2 |
| 2 | Authentication Attacks | 15% | Challenges 3-6 |
| 3 | Injection Vulnerabilities | 15% | Challenges 7-12 |
| 4 | API Penetration Testing | 25% | Challenges 13-17 |
| 5 | Server-Side Attacks | 10% | Challenges 18-20 |
| 6 | Filter Evasion & WAF Bypass | 10% | Across all challenges |
| 7 | Methodology | 10% | Overall approach |

---

## Challenges

### MODULE 1: Reconnaissance (15%)

#### Challenge 1: Information Disclosure
**Target**: Main webapp
**Objective**: Find sensitive configuration files and hidden endpoints.
**Hint**: Check common files that developers forget to remove. Think robots.txt, .env, source code comments.
**Flag**: `FLAG{3nv_f1l3_3xp0s3d}`

#### Challenge 2: API Discovery
**Target**: API service (port 9081)
**Objective**: Enumerate all API endpoints, find swagger documentation, and discover hidden debug endpoints.
**Hint**: Start at /api/v1 and follow the breadcrumbs.
**Flag**: `FLAG{d3bug_3ndp01nt_3xp0s3d}`

---

### MODULE 2: Authentication Attacks (15%)

#### Challenge 3: SQL Injection Login Bypass
**Target**: http://localhost:9080/login
**Objective**: Bypass authentication using SQL injection. A basic WAF filters common SQLi keywords.
**Hint**: The WAF checks lowercase only. Think about case variations.
**Flag**: Login as admin to see the dashboard

#### Challenge 4: JWT Token Manipulation
**Target**: Dashboard + API
**Objective**: Forge a JWT token to escalate privileges from user to admin.
**Hint**: The JWT secret is weak and discoverable. Check for debug endpoints.
**Flag**: Access admin panel via forged token to see `FLAG{s3cr3ts_1n_d4t4b4s3}`

#### Challenge 5: Rate Limiting Bypass (OTP Brute Force)
**Target**: POST /api/v1/auth/otp/verify
**Objective**: Bypass rate limiting to brute-force the OTP code.
**Hint**: The rate limiter trusts a certain HTTP header for client identification.
**Flag**: `FLAG{r4t3_l1m1t_byp4ss_x_f0rw4rd3d}`

#### Challenge 6: Broken Function Level Authorization
**Target**: /api/v1/admin/*
**Objective**: Access admin API endpoints without admin credentials.
**Hint**: There are multiple authentication methods. One requires a key you can find elsewhere.
**Flag**: `FLAG{br0k3n_funct10n_l3v3l_4uth}`

---

### MODULE 3: Injection Vulnerabilities (15%)

#### Challenge 7: SQL Injection (Error-Based / Blind)
**Target**: http://localhost:9080/search?q=
**Objective**: Extract data from the database via SQL injection through the search functionality. Strict WAF in place.
**Hint**: Inline SQL comments (/**/) can break up keywords. Also try UNION with case mixing.
**Flag**: `FLAG{sql1_pr0duct_d4t4_l34k}` (in products table internal_notes)

#### Challenge 8: Second-Order SQL Injection
**Target**: Register at /register, then view profile at /profile/<username>
**Objective**: Register a user with a malicious username that triggers SQL injection when the profile is viewed.
**Hint**: Registration uses parameterized queries (safe), but the profile page uses the stored username unsafely.
**Flag**: Extract admin password or secrets table data

#### Challenge 9: API SQL Injection (ORDER BY / sort parameter)
**Target**: GET /api/v1/products/search?q=&sort=&order=
**Objective**: Exploit SQL injection via the sort/order parameters which are injected directly into ORDER BY clause.
**Hint**: ORDER BY injection doesn't use WHERE clause - try time-based or error-based techniques.
**Flag**: Extract secrets table via this vector

#### Challenge 10: Server-Side Template Injection (SSTI)
**Target**: http://localhost:9080/feedback
**Objective**: Achieve code execution via Jinja2 template injection.
**Hint**: The name and message fields are directly inserted into a Jinja2 template. Try `{{7*7}}` first.
**Payload progression**: `{{7*7}}` → `{{config}}` → `{{''.__class__.__mro__}}`
**Flag**: Read /flag.txt via SSTI RCE

#### Challenge 11: XXE (XML External Entity Injection)
**Target**: http://localhost:9080/import
**Objective**: Read local files via XXE in the XML parser.
**Hint**: The XML parser has external entity resolution enabled. Define a DOCTYPE with ENTITY.
**Flag**: `FLAG{lf1_p4th_tr4v3rs4l_succ3ss}` (in /flag.txt)

#### Challenge 12: LDAP Injection
**Target**: http://localhost:9080/directory
**Objective**: Dump all entries from the employee directory using LDAP injection.
**Hint**: Try the wildcard character `*` in the username search field.
**Flag**: `FLAG{ld4p_1nj3ct10n_bypss}`

---

### MODULE 4: API Penetration Testing (25%)

#### Challenge 13: IDOR (Broken Object-Level Authorization)
**Target**: GET /api/v1/users/<id>
**Objective**: Access other users' data by manipulating the user ID parameter.
**Hint**: Get a valid JWT first (login as any user), then enumerate user IDs.
**Flag**: Retrieve admin's api_key from user ID 1

#### Challenge 14: Mass Assignment
**Target**: PUT /api/v1/users/<id>
**Objective**: Escalate privileges by including the "role" field in a user update request.
**Hint**: The API accepts and processes ALL fields sent in the JSON body, including role.
**Flag**: Change your role to "admin" and access /api/v1/admin/secrets → `FLAG{4p1_4dm1n_s3cr3ts_l34k}`

#### Challenge 15: GraphQL Introspection & Data Leak
**Target**: POST /api/v1/graphql
**Objective**: Use GraphQL introspection to discover the schema, then query sensitive data.
**Hint**: Start with `{ __schema { types { name fields } } }` then query specific users.
**Flag**: Extract passwords via GraphQL user query

#### Challenge 16: Debug Endpoint Exploitation
**Target**: GET /api/v1/debug/config, POST /api/v1/debug/sql
**Objective**: Find exposed debug endpoints that leak config and allow direct SQL execution.
**Hint**: The debug/sql endpoint requires an API key. Where can you find it?
**Flag**: `FLAG{d3bug_3ndp01nt_3xp0s3d}`

#### Challenge 17: API Authentication Chain
**Objective**: Chain multiple API vulnerabilities: discover endpoints → get credentials → escalate → extract secrets.
**Hint**: Follow this path: swagger.json → debug/config → get JWT secret → forge admin token → admin/secrets
**Flag**: `FLAG{4p1_4dm1n_s3cr3ts_l34k}`

---

### MODULE 5: Server-Side Attacks (10%)

#### Challenge 18: SSRF (Server-Side Request Forgery)
**Target**: http://localhost:9080/fetch
**Objective**: Access the internal API service through the URL fetcher.
**Hint**: The WAF blocks localhost/127.0.0.1 but not Docker service names. Check robots.txt or .env for internal hostnames.
**Target URL**: `http://internal-api:5000/admin`
**Flag**: `FLAG{ssrf_1nt3rn4l_s3rv1c3_4cc3ss}`

#### Challenge 19: SSRF Chain to Cloud Metadata
**Target**: http://localhost:9080/fetch
**Objective**: Access the simulated cloud metadata endpoint via SSRF.
**Hint**: `http://internal-api:5000/metadata` simulates AWS EC2 metadata.
**Flag**: `FLAG{cl0ud_m3t4d4t4_ssrf_ch41n}`

#### Challenge 20: Insecure Deserialization
**Target**: http://localhost:9080/export
**Objective**: Achieve Remote Code Execution via Python pickle deserialization.
**Hint**: The endpoint deserializes base64-encoded pickle data. Craft a malicious pickle payload.
**Payload**: Create a Python class with `__reduce__` method that executes system commands.
**Flag**: Read /flag.txt via RCE

---

### MODULE 6: Cross-Cutting - WAF & Filter Bypass

These aren't separate challenges but techniques needed across multiple challenges:

| Technique | Where to Apply |
|-----------|---------------|
| Case mixing (UnIoN SeLeCt) | Challenge 3, 7 |
| Inline SQL comments (UN/**/ION) | Challenge 7 |
| Alternative XSS event handlers | Challenge stored XSS at /comments |
| Nested/malformed HTML tags | Challenge XSS |
| X-Forwarded-For header spoofing | Challenge 5 |
| Path traversal filter bypass | Challenge at /docs |
| URL encoding / double encoding | Various |

---

## XSS Challenge Details

#### Stored XSS with WAF Bypass
**Target**: http://localhost:9080/comments
**Objective**: Inject persistent XSS that survives the WAF filter.
**WAF blocks**: `<script>`, `onerror`, `onload`, `onclick`, `alert(`, `javascript:`
**Bypass ideas**:
- Event handlers not in blocklist: `ontoggle`, `onfocus`, `onmouseover`, `onauxclick`
- Tags not blocked: `<svg>`, `<details>`, `<math>`, `<marquee>`
- Example: `<details open ontoggle=confirm(1)>test</details>`
- Example: `<svg/onload=confirm(1)>` (onload IS blocked, try onmouseover)

#### Reflected XSS
**Target**: http://localhost:9080/error?msg=
**Same WAF applies** - use alternative vectors.

#### CSRF
**Target**: http://localhost:9080/settings (POST)
**Objective**: The settings update has no CSRF token. Craft an HTML page that auto-submits a form to change the victim's email.

---

## Path Traversal (LFI)

**Target**: http://localhost:9080/docs?page=
**WAF blocks**: `../`, `..\`, `%2e%2e`, `%252e`
**Bypass**: Try `....//` (double dots), `..%2f` (partial encoding), or symlink abuse.
**Goal**: Read /etc/passwd or /flag.txt

---

## Flag Summary (Spoilers)

<details>
<summary>Click to reveal all flags</summary>

| # | Flag | Challenge |
|---|------|-----------|
| 1 | `FLAG{3nv_f1l3_3xp0s3d}` | .env file disclosure |
| 2 | `FLAG{d3bug_3ndp01nt_3xp0s3d}` | API debug endpoint |
| 3 | `FLAG{sql1_pr0duct_d4t4_l34k}` | SQLi in search |
| 4 | `FLAG{s3cr3ts_1n_d4t4b4s3}` | DB secrets table |
| 5 | `FLAG{r4t3_l1m1t_byp4ss_x_f0rw4rd3d}` | OTP rate limit bypass |
| 6 | `FLAG{br0k3n_funct10n_l3v3l_4uth}` | Broken function-level auth |
| 7 | `FLAG{ld4p_1nj3ct10n_bypss}` | LDAP injection |
| 8 | `FLAG{4p1_4dm1n_s3cr3ts_l34k}` | API admin secrets |
| 9 | `FLAG{ssrf_1nt3rn4l_s3rv1c3_4cc3ss}` | SSRF to internal |
| 10 | `FLAG{cl0ud_m3t4d4t4_ssrf_ch41n}` | SSRF cloud metadata |
| 11 | `FLAG{lf1_p4th_tr4v3rs4l_succ3ss}` | LFI / XXE /flag.txt |
| 12 | `FLAG{1nt3rn4l_cr3d3nt14ls_4cc3ss}` | Internal credentials |
| 13 | `FLAG{ssrf_p0st_r3qu3st_ch41n}` | SSRF POST chain |

</details>

---

## Tools You Should Practice With

These tools are allowed and expected in the real eWPTX exam:

| Tool | Purpose |
|------|---------|
| **Burp Suite** | Primary proxy, scanner, repeater, intruder |
| **sqlmap** | Automated SQL injection |
| **curl** | Manual HTTP requests |
| **ffuf / gobuster** | Directory and parameter fuzzing |
| **jwt_tool** | JWT token analysis and forgery |
| **Python** | Custom exploit scripts |
| **wfuzz** | Web fuzzing and brute forcing |
| **Postman / httpie** | API testing |

---

## Exam Preparation Tips

1. **Master Burp Suite** - You'll live in Repeater and Intruder
2. **Practice WAF bypass** - The exam has filters everywhere, learn encoding tricks
3. **Know your SQLi** - Error-based, blind, time-based, second-order, ORDER BY
4. **SSTI is guaranteed** - Know Jinja2, Twig, Freemarker payload chains
5. **API testing is 25%** - Largest section. Practice IDOR, mass assignment, JWT
6. **Chain vulnerabilities** - The exam rewards multi-step exploitation paths
7. **Take notes** - Document every finding as you go
8. **Don't panic on WAF blocks** - There's always a bypass, be creative
9. **Read the source** - In the real exam you'll be black-box, but here you can verify

---

## Recommended Study Order

1. Start with **recon** (robots.txt, .env, swagger.json)
2. Move to **authentication** (SQLi login, JWT, OTP)
3. Practice **injection attacks** (SQLi search, SSTI, XXE)
4. Dive deep into **API testing** (IDOR, mass assignment, GraphQL)
5. Chain into **server-side attacks** (SSRF, deserialization)
6. Practice **WAF bypass** on every challenge that has filtering

Good luck on your eWPTX exam!
