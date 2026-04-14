# eWPTX Exam Practice Labs

Three Docker-based practice labs designed for **eWPTXv3** (eLearnSecurity Web Application Penetration Testing eXtreme) exam preparation. Each lab increases in difficulty, covering all exam modules with intentionally vulnerable web applications.

> **DISCLAIMER**: These labs are for **EDUCATIONAL PURPOSES ONLY**. They contain intentionally vulnerable applications. Never deploy on production or internet-facing servers. Only use these techniques against systems you own or have written permission to test.

## Lab Overview

| | Basic | Hard | Insane |
|---|---|---|---|
| **Directory** | `ewptx-lab/` | `ewptx-lab-hard/` | `ewptx-lab-insane/` |
| **Containers** | 4 | 7 | 10 |
| **Flags** | 13 | 20 | 25+ |
| **Difficulty** | Beginner-Intermediate | Intermediate-Advanced | Advanced-Expert |
| **Single-vuln flags** | Yes | Some | None (all require chaining) |
| **WAF** | Basic keyword filter | Multi-layer regex + URL decode | Triple-encoding + advanced evasion |
| **Databases** | MySQL | MySQL + MongoDB | MySQL + MongoDB + Redis |
| **Languages** | Python | Python + Node.js | Python + Node.js + Nginx |
| **Network layers** | 2 | 2 | 3 (frontend/dmz/backend) |
| **RAM needed** | ~2GB | ~4GB | ~6GB |
| **Disk needed** | ~3GB | ~5GB | ~8GB |

### Vulnerability Coverage by Lab

| Vulnerability | Basic | Hard | Insane |
|---|:---:|:---:|:---:|
| SQL Injection (error/blind/2nd-order) | x | x | x |
| XSS (stored/reflected + WAF bypass) | x | x | x |
| SSTI (Jinja2) | x | sandbox | sandbox |
| XXE (XML External Entity) | inline | blind/OOB | blind/OOB |
| SSRF | single-hop | multi-hop | PDF/webhook chain |
| CSRF | no token | weak token | weak validation |
| JWT manipulation | weak secret | RS256->HS256 | HS256 forgery |
| Deserialization | pickle | pickle+HMAC | pickle+HMAC |
| IDOR | basic | UUID-based | predictable UUID |
| Path Traversal / LFI | basic WAF | advanced WAF | XSLT-based |
| API testing | REST | REST+GraphQL | REST+GraphQL+batching |
| Mass Assignment | - | x | x |
| NoSQL Injection | - | MongoDB | MongoDB |
| Prototype Pollution | - | lodash.merge | lodash.merge->eval() |
| WebSocket attacks | - | auth bypass | SQL injection via WS |
| Race Condition | - | wallet TOCTOU | - |
| Rate Limit Bypass | - | X-Forwarded-For | multi-header rotation |
| OAuth2 exploitation | - | - | redirect_uri + client reg |
| SAML forgery | - | - | unsigned assertion |
| HTTP Request Smuggling | - | - | CL.TE via Nginx |
| Cache Poisoning | - | - | X-Forwarded-Host |
| CRLF Injection | - | - | header injection via proxy |
| CORS Misconfiguration | - | - | reflected Origin |
| XSLT Injection | - | - | document() file read |
| Host Header Poisoning | - | x | - |
| DNS Rebinding | - | - | simulated TTL=0 |
| HTTP Param Pollution | - | x | - |

## Prerequisites

- **Docker** and **Docker Compose** installed
- **Kali Linux** recommended (all tools pre-installed)
- Minimum RAM and disk as listed above

### Install Docker on Kali Linux

```bash
sudo apt update
sudo apt install -y docker.io docker-compose
sudo systemctl enable docker --now
sudo usermod -aG docker $USER
# Log out and back in, then verify:
docker info
```

## Quick Start

Each lab has a `setup.sh` script that checks all requirements and launches the lab.

```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/ewptx-labs.git
cd ewptx-labs

# Pick your difficulty:

# BASIC (start here)
cd ewptx-lab
chmod +x setup.sh
sudo ./setup.sh start

# HARD
cd ewptx-lab-hard
chmod +x setup.sh
sudo ./setup.sh start

# INSANE
cd ewptx-lab-insane
chmod +x setup.sh
sudo ./setup.sh start
```

### Setup Script Commands

```bash
./setup.sh start    # Check deps + build + launch
./setup.sh stop     # Stop all containers
./setup.sh reset    # Destroy all data + rebuild (fresh start)
./setup.sh status   # Show container status
./setup.sh logs     # Tail all logs
./setup.sh logs db  # Tail logs for a specific service
```

## How to Approach the Labs

### Recommended Progression

1. **Start with the Basic lab** - learn fundamentals of each vulnerability type
2. **Move to Hard** once you can capture 10+ flags in Basic without hints
3. **Tackle Insane** only when you can capture 15+ flags in Hard

### Attack Methodology (Follow This Order)

1. **Reconnaissance first** - always start with recon before touching anything
   - Check `robots.txt`, `.env`, `.well-known/*`, `/api/*/docs`, OpenAPI specs
   - Map all endpoints with ffuf/gobuster
   - Identify technologies and frameworks
2. **Authentication attacks** - try to get elevated access early
   - SQLi login bypass, JWT forgery, OAuth exploitation
3. **Injection attacks** - the core of eWPTX
   - SQL injection (use sqlmap with `--tamper` for WAF bypass)
   - SSTI, XXE, XSLT injection
4. **API testing** - biggest exam module at 25%
   - IDOR, mass assignment, GraphQL introspection
5. **Server-side attacks** - chain vulnerabilities
   - SSRF chains, deserialization, prototype pollution
6. **Advanced techniques** (Insane lab only)
   - HTTP smuggling, cache poisoning, DNS rebinding

### Tools You Should Master

| Tool | What For | Install |
|------|----------|---------|
| Burp Suite | Primary proxy, repeater, intruder | Pre-installed on Kali |
| sqlmap | SQL injection automation | `sudo apt install sqlmap` |
| ffuf | Directory/parameter fuzzing | `sudo apt install ffuf` |
| jwt_tool | JWT analysis and forgery | `pip install jwt_tool` or `git clone` |
| wscat | WebSocket testing | `npm install -g wscat` |
| curl | Manual HTTP requests | Pre-installed |
| Python3 | Custom exploit scripts | Pre-installed |
| nuclei | Automated vulnerability scanning | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| Postman / httpie | API testing | `sudo apt install httpie` |

## DO's and DON'Ts for Lab Stability

### DO

- **DO** use `./setup.sh reset` if the lab gets into a broken state
- **DO** rate-limit your scans (use `--rate-limit` or `--delay` flags)
- **DO** use Burp Repeater for manual testing before running automated tools
- **DO** keep notes of every finding as you go (CherryTree, Obsidian, or plain text)
- **DO** test one vulnerability at a time - don't blast everything simultaneously
- **DO** check `docker-compose logs -f` if something stops working
- **DO** restart individual services if they crash: `docker-compose restart webapp`
- **DO** read the README in each lab folder for challenge-specific hints

### DON'T

- **DON'T** run aggressive automated scanners (Nikto, wpscan, etc.) against the lab - they'll flood it with requests and may crash containers
- **DON'T** run `sqlmap` without `--threads 1` and `--delay 1` - high thread counts can crash MySQL
- **DON'T** try to DoS the lab with GraphQL depth bombs - it will OOM the container
- **DON'T** modify files inside running containers (use `docker-compose restart` instead)
- **DON'T** expose these labs to your network - only use localhost
- **DON'T** run multiple labs simultaneously unless you have 16GB+ RAM
- **DON'T** use `--force` or destructive Docker commands on lab volumes unless resetting
- **DON'T** run vulnerability scanners against anything except localhost
- **DON'T** skip the Basic lab - it builds foundations you need for harder labs

### Troubleshooting

| Problem | Solution |
|---------|---------|
| "Cannot connect to Docker daemon" | `sudo systemctl start docker` |
| "Port already in use" | Stop conflicting service or change port in docker-compose.yml |
| Container keeps restarting | Check logs: `docker-compose logs <service>` |
| MySQL connection refused | Wait longer after startup (60s), or `docker-compose restart db` |
| "No space left on device" | `docker system prune -a` to clean old images |
| Lab feels broken after testing | `./setup.sh reset` for a clean start |
| MongoDB not initializing | `docker-compose down -v` then start again (volume must be fresh) |
| Node service crashing | Check if `node_modules` was committed; delete and let Docker rebuild |

### Performance Tips

- Allocate at least **2 CPU cores** and **4GB RAM** to Docker (8GB for Insane lab)
- If running in a VM, give it adequate resources
- Close other heavy applications while running labs
- Use `docker stats` to monitor container resource usage
- If a container uses too much memory, restart it: `docker-compose restart <service>`

## eWPTX Exam Tips

1. **The exam is 18 hours** - plan your time, don't spend more than 30 min on one vector
2. **API testing is 25%** of the exam - practice this heavily
3. **WAF bypass is everywhere** - learn encoding tricks, case mixing, inline comments
4. **Chain vulnerabilities** - the exam rewards multi-step exploitation
5. **Take screenshots and notes** - you need them for the 45 questions
6. **Tools are unrestricted** - use sqlmap, Burp, anything you want
7. **Research is key** - Google-fu matters more than memorization
8. **Don't panic on WAF blocks** - there is always a bypass

## Repository Structure

```
ewptx-labs/
├── README.md                   # This file
├── LICENSE                     # MIT License
├── .gitignore
├── .dockerignore
│
├── ewptx-lab/                  # BASIC difficulty
│   ├── setup.sh                # Automated setup script
│   ├── README.md               # Challenge guide
│   ├── docker-compose.yml
│   ├── webapp/                 # Flask web app
│   ├── api/                    # REST API
│   ├── internal/               # SSRF target
│   └── db/                     # MySQL init
│
├── ewptx-lab-hard/             # HARD difficulty
│   ├── setup.sh
│   ├── README.md
│   ├── docker-compose.yml
│   ├── webapp/                 # Flask + advanced WAF
│   ├── api/                    # Flask + MongoDB
│   ├── node-service/           # Express.js
│   ├── gateway/                # SSRF relay
│   ├── internal/               # Deep target
│   └── db/                     # MySQL + MongoDB init
│
└── ewptx-lab-insane/           # INSANE difficulty
    ├── setup.sh
    ├── README.md
    ├── docker-compose.yml
    ├── nginx/                  # Reverse proxy (smuggling/cache)
    ├── webapp/                 # Flask main app
    ├── auth-svc/               # OAuth2/SAML service
    ├── api-gateway/            # Node.js GraphQL
    ├── pdf-service/            # PDF generation (SSRF)
    ├── webhook-svc/            # Webhook processor (DNS rebind)
    ├── internal-vault/         # HashiCorp Vault clone
    └── db/                     # MySQL + MongoDB init
```

## Contributing

Pull requests welcome. If you find bugs in the intentional vulnerabilities (ironic, I know) or want to add more challenges, feel free to contribute.

## License

MIT License - see [LICENSE](LICENSE) for details.

**For educational purposes only. Use responsibly.**
