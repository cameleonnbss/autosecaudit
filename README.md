# AutoSecAudit

**Automated Security Assessment Tool** for web applications and infrastructure.

AutoSecAudit discovers the attack surface, runs a wide range of non-destructive
security checks, validates findings with controlled probes, and produces a
detailed report (HTML, JSON, Markdown) at the end.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> ⚠️ **Authorized testing only.** This tool is intended exclusively for systems
> you own or for which you have explicit written authorization to test. Every
> scan needs a **signed authorization record for that exact host** — there is no
> flag that bypasses it (see [Authorization model](#authorization-model)).
>
> **Legal:** the author and contributors accept no liability for misuse. All
> responsibility rests with the person running the tool — see
> [DISCLAIMER.md](DISCLAIMER.md). Unauthorized access is a criminal offence.

## Quick start

Clone the repository (GitHub: **cameleonnbss**):

```bash
# Linux / macOS
git clone https://github.com/cameleonnbss/autosecaudit.git
cd autosecaudit
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python3 autosecaudit.py
```

```powershell
# Windows (PowerShell or cmd)
git clone https://github.com/cameleonnbss/autosecaudit.git
cd autosecaudit
py -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
py autosecaudit.py
```

Or simply double-click `run.bat` on Windows (it uses the `py` launcher and
falls back to `python`).

### Standalone Windows executable (no Python needed)

Download `AutoSecAudit.exe` from the
[Releases](https://github.com/cameleonnbss/autosecaudit/releases) page. The
single file contains the Python runtime, every dependency, `config.yaml`,
`config/rules.yaml` and the wordlists. Nothing to install.

```powershell
AutoSecAudit.exe --help
AutoSecAudit.exe --list-modules
AutoSecAudit.exe --authorize https://staging.example.com --operator "You" --attest "I own this host and authorize the test"
AutoSecAudit.exe https://staging.example.com --mode standard --yes
```

- Put the `.exe` in a folder you can write to. On first run it creates
  `authorizations/`, `logs/` and `reports/` **next to the executable**.
- Verify the download with `SHA256SUMS.txt` from the same release.
- SmartScreen may warn because the file is not code-signed: *More info →
  Run anyway*.
- No external tools are called. DNS uses `dnspython`, HTTP uses `requests`;
  `whois`, `nmap`, `openssl` and `curl` are not required.

Nothing is left out of the executable: there is no module that needs a system
binary or a Python package at run time. Only network access is needed, and DNS
resolution plus OSINT/RDAP lookups require it.

> Created by **cameleonnbss** (aka *camzzz*) —
> [github.com/cameleonnbss](https://github.com/cameleonnbss) — see
> [LICENSE](LICENSE) (MIT, 2026).

## Features

- **CLI interface** with interactive mode selection
- **Authorization gate** — signed, per-host, expiring attestation records;
  no scan starts without one, and `--yes` never bypasses the record
- **Scope enforcement in the HTTP client** — out-of-scope hosts, out-of-scope
  redirect hops and private/link-local destinations are refused before any
  packet leaves the machine
- **Audit trail** — authorizations, revocations and scan starts are appended to
  `authorizations/audit.log` (HMAC-signed JSONL)
- **Optional proof of control** — DNS TXT or `/.well-known/` challenge before a
  record is marked verified
- **Proof-of-ownership gate** (`--require-proof`) — verifies control of the
  target through a DNS TXT record or a `/.well-known` file before scanning
- **Authenticated scans** — HTTP Basic auth and/or session cookie applied to
  every request
- **Flexible target input** — `https://example.com`, `example.com` or
  `192.0.2.10:8443` are all accepted
- **Modular architecture** — 70+ detection modules
- **Animated ASCII UI** — radar sweep, phase chain, spinner and a boxed
  end-of-run summary; plain single lines when the output is not a TTY
- **Site OSINT** — hosting provider, geolocation, ISP/ASN, registrar, domain age,
  expiration, nameservers, public emails (WHOIS/RDAP + mailto links on pages),
  **SPF/DKIM/DMARC/MX/CAA DNS records**, reverse DNS, first archived snapshot,
  protections
- **Full surface in reports** — every discovered page, API endpoint, URL parameter,
  subdomain and alive-subdomain detail is listed (HTML table + Markdown + JSON),
  plus a post-scan **Surface + OSINT viewer** in the menu
- **Red-team adaptive engine** — modules self-enable based on what discovery finds
- **Auto-exploitation pass** (`--exploit`) — confirms each HIGH/CRITICAL finding
  with a safe PoC (XSS, SQLi, open redirect, SSTI, cmd injection, exposed files...)
- **Controlled brute force** (`--brute-force`) — rate-limited password test on
  discovered login forms with a small wordlist (capped at 100 attempts)
- **Non-destructive payloads** — every test is designed to detect, never to destroy or modify data
- **Anti-false-positive** logic — SPA catch-all detection, baseline comparison,
  multiple checks, confidence scoring
- **Severity scoring** (CRITICAL / HIGH / MEDIUM / LOW / INFO) with CVSS mapping
- **CVE correlation** against a built-in knowledge base
- **Reports** in HTML (visual, with OSINT table), JSON (structured), and Markdown (readable)
- **Logging** with automatic secret redaction
- **Rate limiting**, timeouts, retries, caching, deduplication
- **Graceful CTRL+C** handling

## Authorization model

A scan is only allowed on a host that has an authorization record. The record
holds the operator name, an optional engagement reference, the operator's own
attestation, a creation date, an expiry date and the covered hosts. It is
HMAC-SHA256 signed with a per-installation key
(`authorizations/.secret.key`, mode `0600`), so hand-editing or copying a record
from another machine invalidates it.

```bash
# 1. Record the authorization (30-day default, per host)
python3 autosecaudit.py --authorize https://staging.example.com \
    --operator "Cam" \
    --engagement "TICKET-142" \
    --attest "I own staging.example.com and authorize this assessment"

# 2. Optional: prove control of the domain (DNS TXT or /.well-known/ token)
python3 autosecaudit.py --authorize https://staging.example.com --proof
python3 autosecaudit.py --authorize https://staging.example.com \
    --verify-control asa-<token>

# 3. Scan — the record is required, --yes only skips the YES prompt
python3 autosecaudit.py https://staging.example.com --mode standard --yes

# Inspect or revoke
python3 autosecaudit.py --authz-list
python3 autosecaudit.py --revoke https://staging.example.com
```

A record covers its apex host and that host's subdomains (never an unrelated
domain). Extra hosts can be added with `--scope api.example.com,cdn.example.com`
and must stay inside the same namespace.

The HTTP client enforces the scope on every request **and on every redirect
hop**: a redirect to another domain, and any destination resolving to a
private, loopback or link-local address, is refused and reported
(`[scope] refused …`). Local lab targets are the only exception, and only
because their record is flagged local.

Set `authorization.require_proof_of_control: true` in `config.yaml` to make
proof of control mandatory for every host (recommended for teams).

### Proof of ownership (second, independent gate)

A hash of a local file proves nothing: anyone can hash any file. AutoSecAudit
can additionally verify control over the target itself with read-only proofs:

1. **DNS TXT** record on `_autosecaudit.<domain>` containing the token, or
2. **HTTPS file** at `/.well-known/autosecaudit-verification.txt` on the
   target origin containing the token (works for bare IPs too).

```bash
# 1. get a token and the exact DNS / file instructions
py autosecaudit.py https://example.com --verify-ownership

# 2. publish the token, then scan with ownership enforced
py autosecaudit.py example.com --mode deep --require-proof \
    --ownership-token autosecaudit-verify-....
```

`--authorize ... --proof` uses the same artefact, so a record that is already
proof-verified satisfies `--require-proof` without republishing anything.
Ownership is enforced by default in the shipped `config.yaml`
(`safety.require_ownership_proof: true`); a failed verification aborts before
any test is sent.

### Authenticated scans

`target.auth` is applied by the HTTP client to every request: `username` /
`password` enable HTTP Basic auth, `cookie` seeds the session cookie jar (the
client keeps cookies set by the login flow). The same values can be passed with
`--username`, `--password` and `--cookie`, but the command line is visible in
shell history, so `config.yaml` is preferred. Credentials are redacted from the
scan log.

## Architecture

```
autosecaudit/
├── autosecaudit.py          # main entry point / orchestrator
├── config/
│   └── __init__.py          # config loader (YAML -> ScanConfig)
├── modules/
│   ├── authz.py             # signed authorization records, scope, audit
│   ├── base.py              # abstract BaseModule
│   ├── http_client.py       # rate-limited, retrying HTTP client
│   ├── ui.py                # ANSI color console output
│   ├── logger.py            # secret-redacting logger
│   ├── discovery/           # DNS, HTTP, robots, sitemap, JS, forms, ports
│   ├── headers/             # security headers, TLS, cookies, methods
│   ├── injection/           # XSS, SQLi, NoSQLi, cmdi, LDAP, SSTI, XPath, traversal
│   ├── access_control/      # IDOR/BOLA, unauthenticated access, admin endpoints
│   ├── auth/                # CSRF, session, logout, fixation
│   ├── api/                 # OpenAPI, CORS, unauth endpoints, data exposure
│   ├── files/               # sensitive paths, dir listing, secrets
│   ├── infrastructure/      # ports, services, banners, TLS
│   ├── cve/                 # version-to-CVE correlation
│   └── reporting/           # HTML / JSON / Markdown generators
├── reports/                 # generated reports
├── logs/                    # scan logs (secrets auto-redacted)
├── wordlists/              # brute-force data (see below)
├── templates/
├── requirements.txt
├── config.yaml
└── run.bat
```

## Installation

```bash
# On Windows, use the py launcher (or python3 on macOS/Linux)
py -m pip install -r requirements.txt
```

## Usage

### Windows (double-click `run.bat`)

The `run.bat` file automatically uses the `py` launcher and falls back to
`python` if unavailable.

### Wordlists (brute force)

The brute-force pass loads passwords **French-first**, interleaving real
data with name+date generations:

| File | Content | Lines |
|------|---------|-------|
| `french_real_passwords.txt` | real leaked FR passwords (SecLists Language-Specific) | ~20k |
| `french_top.txt` | `Prénom+Année` / `Nom+Année` combos from real names | 10k |
| `french_good.txt` | medium-tier French name patterns | 30k |
| `french_combos.txt` / `french_master.txt` | full generated tiers | ~500k |
| `names_real.txt` / `last_names_real.txt` | real name pools (n0kovo, FR-filtered) | |
| `data/names/` | real n0kovo name lists (62k + 80k first, 297k last) | |
| `data/passwords/` | FR leaked lists, FR vocabulary, Top207/Top1575, usernames | |

Generation combines: real French names extracted from leaked passwords,
440k+ real n0kovo names (French-filtered), birth years 1940-2011, full dates,
capitals, leet, separators (`. _ - @`), email-style candidates
(`prenom.nom@orange.fr`), and initials — with an interleave that keeps
world-top passwords (`123456`, `password123`) inside the capped budget.

Regenerate anytime:

```bash
py wordlists/generate_french.py
py wordlists/generate_wordlists.py
```

### Auto-exploitation & brute force

```bash
# Confirm each HIGH/CRITICAL finding with a safe PoC
py autosecaudit.py https://example.com --mode deep --exploit --yes

# Credential tests need the extra --aggressive opt-in (capped, rate-limited,
# audited in authorizations/audit.log)
py autosecaudit.py https://example.com --mode deep --exploit \
    --brute-force --aggressive --yes
```

The auto-exploitation pass re-executes a safe proof-of-concept for each
HIGH/CRITICAL finding (markers only — no data modification), raises
confidence to 95%+ on confirmed ones, and labels them `[CONFIRMED]`.
Brute force is opt-in, capped at 100 attempts, rate-limited, and only
runs against login forms discovered in scope.

### Post-scan action menu

After a scan finishes, an interactive menu offers follow-up actions
(auto-enabled in a real terminal; skip with `--no-menu`):

```text
        POST-SCAN ACTION MENU
  ┌─ ATTACK OPTIONS ─────────────────────────────┐
  │ [1]  Targeted re-test      probe an endpoint │
  │      (XSS/SQLi/SSTI/CMDi/NoSQLi/traversal…) │
  │ [2]  Exploit pass          safe PoCs         │
  │ [3]  DDoS assessment       resilience check  │
  │ [4]  Credential test       capped, opt-in    │
  │ [5]  Full assault          all vectors, all  │
  │      endpoints (safe probes)                 │
  │ [6]  SSRF canary           URL-fetch check   │
  │ [7]  JWT analysis          token hardening    │
  │ [8]  CORS exploit check    origin reflection │
  │ [9]  Clickjacking PoC      frame test        │
  └──────────────────────────────────────────────┘
  ┌─ ANALYSIS ───────────────────────────────────┐
  │ [10] Findings details    evidence & fixes    │
  │ [11] Attack graph        visualization      │
  │ [12] Reports             open reports        │
  └──────────────────────────────────────────────┘
  [13] New scan             restart new target
  [14] Quit
```

Each attack action opens with its own ASCII art banner. Every action
stays within the safety policy: probes use harmless markers, brute
force is capped and rate-limited, and DDoS assessment only measures
resilience without attacking.

### Any platform

```bash
# Windows
py autosecaudit.py

# macOS / Linux
python3 autosecaudit.py
```

### With arguments

```bash
# First run: record the authorization for this host
py autosecaudit.py --authorize https://example.com
# Then scan
py autosecaudit.py https://example.com --mode standard
```

### Interactive flow

```
╔══════════════════════════════════════════════╗
║              AUTOSECAUDIT                    ║
║     Automated Security Assessment Tool       ║
╚══════════════════════════════════════════════╝

Target URL / IP : https://example.com

Scan mode:
  [1] Quick        — fastest, safest checks only
  [2] Standard     — balanced web checks
  [3] Deep         — thorough, all injection vectors
  [4] Infrastructure — ports & services on in-scope hosts
  [5] Full Audit   — every module
Choice: 2

AUTHORIZED TEST ONLY
  Operator    : Cam
  Engagement  : TICKET-142
  Attestation : I own staging.example.com and authorize this assessment
  Expires     : 2027-01-05T10:00:00+00:00
Type YES to confirm this scope: YES
```

If no valid record exists for the host, the scan stops before the first
request and prints the `--authorize` command to run.

## Scan Modes

| Mode | Description |
|------|-------------|
| `quick` | Fastest — headers, TLS, cookies, robots, files only |
| `standard` | Balanced web checks including XSS, SQLi, traversal, CSRF, API |
| `deep` | All injection vectors including NoSQLi, cmdi, LDAP, SSTI, XPath |
| `infrastructure` | Ports, services, banners, TLS on in-scope hosts |
| `full` | Every module enabled |

## Selecting modules (and CI gate)

`--list-modules` prints the inventory offline: category, safety class
(`passive` / `active` / `intrusive`) and whether the module runs in the
selected mode.

```bash
py autosecaudit.py --list-modules
py autosecaudit.py --list-modules --mode full

# Run only a few modules (discovery always runs: the others consume it)
py autosecaudit.py https://staging.example.com --only headers,cookies,csp_quality --yes

# Skip the slow or noisy ones
py autosecaudit.py https://staging.example.com --skip subdomains,infrastructure --yes

# Hard ceiling on outbound requests
py autosecaudit.py https://staging.example.com --max-requests 500 --yes

# CI gate: exit code 3 when a HIGH or CRITICAL finding exists
py autosecaudit.py https://staging.example.com --yes --fail-on high

# Plan only: modules, gates and warnings; not a single request is sent
py autosecaudit.py https://staging.example.com --mode deep --dry-run

# Baseline: the gate only counts findings that are new since that report
py autosecaudit.py https://staging.example.com --yes --fail-on high \
    --baseline reports/previous_scan.json
```

Exit codes: `0` scan completed (and gate passed), `1` refused / invalid
arguments, `2` scan error, `3` `--fail-on` threshold reached. Module names are
validated before the first request, so a typo never widens a scan.

## Configuration (`config.yaml`)

```yaml
target:
  url: "https://example.com"
  allowed_hosts: ["example.com", "www.example.com"]
  auth:
    username: ""          # HTTP Basic auth (optional)
    password: ""
    cookie: ""            # e.g. "session=abc; theme=dark"

scan:
  mode: standard
  threads: 5
  timeout: 10
  rate_limit: 2

modules:
  discovery: true
  headers: true
  xss: true
  # ...

safety:
  authorized_only: true
  destructive_tests: false
  brute_force: false
  require_ownership_proof: true
  ownership_token: ""
```

**Destructive options are disabled by default and cannot be toggled on accidentally.**

## Checks Performed

### Configuration
- HTTPS enforcement, TLS certificate validity & hostname match
- HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- Cookie flags (Secure, HttpOnly, SameSite)
- Server / X-Powered-By banner disclosure
- Dangerous HTTP methods (PUT, DELETE, TRACE)
- Verbose error responses

### Injection (non-destructive)
- Reflected XSS, Stored XSS (read-only)
- SQL injection (error-based + boolean-based)
- NoSQL injection
- Command injection (echo marker)
- LDAP injection
- Server-Side Template Injection (SSTI)
- XPath injection
- Path traversal

### Access Control
- IDOR / BOLA via numeric ID manipulation
- Unauthenticated access to sensitive endpoints
- Exposed admin interfaces

### Auth & Sessions
- Missing CSRF tokens on POST forms
- Session cookie expiry behavior
- Logout via GET (CSRF-on-logout)
- Session fixation markers

### API
- Exposed OpenAPI/Swagger documentation
- Permissive CORS (origin reflection + credentials)
- Unauthenticated API endpoints
- Excessive data exposure (sensitive fields in JSON)
- Unexpected HTTP methods
- Mass-assignment risk indicators

### Files
- 30+ sensitive paths (.env, .git, backups, configs, logs)
- Directory listing
- Secret patterns in public responses (AWS keys, GitHub tokens, JWTs, private keys)

### Infrastructure
- Port scan (common ports) on in-scope hosts
- Service & version identification via banners
- Insecure/deprecated services (FTP, Telnet, Redis, etc.)
- TLS protocol & cipher suite validation

### Subdomains
- Enumeration via Certificate Transparency (crt.sh) + DNS wordlist
- Per-subdomain probing: HTTP/HTTPS reachability, server banner, technologies
- **Login page discovery** on each subdomain (the classic forgotten `login.example.com`)
- Admin / management surface detection
- Sensitive file checks (`/.env`, `/.git/config`), API docs exposure
- Missing security headers on every alive subdomain
- CNAME subdomain takeover fingerprints
- Results wired into the attack graph and the HTML/JSON/Markdown reports

### Modern web policy & supply chain (passive)
- COOP / COEP / CORP cross-origin isolation headers
- CSP quality: `unsafe-inline`, `unsafe-eval`, wildcard sources, missing directives
- `Cache-Control` on HTML and sensitive pages
- `security.txt` (RFC 9116): presence, `Contact`, `Expires`
- `.well-known` inventory (OIDC, assetlinks, apple-app-site-association, change-password)
- Exposed JavaScript source maps
- DNSSEC, CAA, MTA-STS and TLS-RPT
- HSTS preload readiness, HTTP to HTTPS redirect, `Alt-Svc` h3
- WebDAV exposure (`OPTIONS` / `PROPFIND`, read-only)
- Subresource Integrity on cross-origin scripts and stylesheets
- Mixed content on HTTPS pages
- JSONP callback reflection
- Legacy `crossdomain.xml` / `clientaccesspolicy.xml`
- Sensitive paths disclosed in `robots.txt`
- Third-party script / iframe inventory
- Dangerous JavaScript sinks (DOM-XSS review signal)
- Secrets and TODOs in HTML comments (values masked)
- Form security: GET password forms, HTTP actions, password autocomplete
- `Permissions-Policy`: missing policy, powerful features granted to `*`
- `Referrer-Policy`: missing, `unsafe-url`, legacy downgrade-only values
- MIME sniffing: `X-Content-Type-Options` absent, HTML served as another type
- Obsolete headers: `X-XSS-Protection`, HPKP, `Expect-CT`
- PWA manifest: `scope` / `start_url` escaping the origin, HTTP on HTTPS
- `Integrity-Policy` / CSP `require-sri-for` coverage
- Logout endpoints without `Clear-Site-Data`
- Verbose error pages and soft-404 masking (one harmless random-path probe)

### CVE
- Correlation against a built-in KB (Log4Shell, Spring4Shell, Struts, Joomla, etc.)
- Findings always marked as potential — manual verification required

## Reports

Generated in `reports/`:

- **HTML** — visual report with severity cards, bar chart, detailed findings
- **JSON** — fully structured for programmatic consumption
- **Markdown** — human-readable, version-control friendly
- **SARIF 2.1.0** — for GitHub Code Scanning and other CI consumers
  (`reporting.formats.sarif`, on by default)

Every report embeds the authorization record used for the scan (operator,
engagement, attestation, expiry, proof-of-control status) with the record's
SHA-256 fingerprint, so a report can be tied back to a specific authorization.
The number of requests refused by the scope guard is reported as well.

## Local lab

`lab/vulnerable_app.py` is a deliberately vulnerable app bound to
`127.0.0.1:8081` (reflected XSS, IDOR on `/api/users/<id>`, unprotected
`/admin`, weak demo login). It is the safe way to exercise the scanner:

```bash
python3 lab/vulnerable_app.py &
python3 autosecaudit.py --authorize http://127.0.0.1:8081 \
    --operator "me" --attest "This is my own local lab environment"
python3 autosecaudit.py http://127.0.0.1:8081 --mode standard --yes
```

Never deploy that file anywhere reachable.

## Safety Guarantees

- ❌ No destructive payloads
- ❌ No data modification
- ❌ No brute force by default (requires `--aggressive`)
- ❌ No mass file download
- ✅ Signed, expiring, per-host authorization record required before any request
- ✅ Scope enforced in the HTTP client, including redirects
- ✅ Private / loopback / link-local destinations refused unless local lab
- ✅ Audit trail of authorizations and scan starts
- ✅ Rate limiting, timeouts & optional request budget (`--max-requests`)
- ✅ Module allow-list / deny-list validated before any request
- ✅ `--dry-run` prints the full plan offline, before any request
- ✅ `--baseline` keeps a known backlog from failing CI again
- ✅ Secret redaction in logs
- ✅ CTRL+C graceful stop

## Testing

```bash
# Linux / macOS
python3 -m unittest discover -s tests -t .

# Windows
py -m unittest discover -s tests -t .
```

## Build the executable

Windows, from the repository root:

```bat
packaging\build_windows.bat
```

Or manually, on any OS:

```bash
pip install -r requirements.txt pyinstaller
pyinstaller packaging/autosecaudit.spec --clean --noconfirm
# -> dist/AutoSecAudit.exe (Windows) / dist/AutoSecAudit (Linux, macOS)
```

The spec bundles `config.yaml`, `config/rules.yaml` and `wordlists/`. At run
time `authorizations/`, `logs/` and `reports/` are created next to the
executable. The GitHub workflow
`.github/workflows/release-windows.yml` builds the Windows file, runs the
tests, smoke-tests `--list-modules` and publishes the release with
`SHA256SUMS.txt`.

Changes per version are listed in [CHANGELOG.md](CHANGELOG.md).

## License

MIT © 2026 **cameleonnbss** (camzzz) — see [LICENSE](LICENSE).

[![GitHub](https://img.shields.io/badge/GitHub-cameleonnbss-181717?logo=github)](https://github.com/cameleonnbss)

Use responsibly and only on systems you own or are authorized to test.
