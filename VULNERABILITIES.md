# Vulnerability Register (answer key)

Use this as the checklist when reviewing the scanner output. "Line" is the line of the vulnerable code (the line right after the `VULN-` marker comment). You can also search the repo for `VULN-` to jump to each item.

## Summary

| Category | Count |
|---|---|
| SAST - Node.js (app.js) | 33 |
| SAST - Browser JS (public/index.html) | 6 |
| SAST - Python (app.py) | 23 |
| Hardcoded Secrets | 12 |
| IaC - Docker / Compose | 13 |
| IaC - Terraform | 8 |
| IaC - Kubernetes | 5 |
| **Total (code, secrets, IaC)** | **100** |

## SAST - Node.js (app.js)

| ID | File | Line | Vulnerability | CWE | Severity | Details | Detected? (Y/N) |
|---|---|---|---|---|---|---|---|
| VULN-JS-01 | `app.js` | 25 | Permissive CORS with credentials | CWE-942 | Medium | Any origin allowed, credentials enabled | |
| VULN-JS-02 | `app.js` | 28 | Insecure session config | CWE-614 | Medium | Hardcoded secret, secure=false, httpOnly=false | |
| VULN-JS-03 | `app.js` | 31 | TLS certificate validation disabled globally | CWE-295 | High | NODE_TLS_REJECT_UNAUTHORIZED=0 | |
| VULN-JS-04 | `app.js` | 41 | SQL injection (string concatenation) | CWE-89 | Critical | req.query.id concatenated into query | |
| VULN-JS-05 | `app.js` | 48 | Weak password hashing (MD5) | CWE-327 | High | MD5 is broken for passwords | |
| VULN-JS-06 | `app.js` | 50 | SQL injection (template literal) enabling auth bypass | CWE-89 | Critical | Login query built from user input | |
| VULN-JS-07 | `app.js` | 52 | Sensitive data written to logs | CWE-532 | Medium | Plaintext password logged | |
| VULN-JS-08 | `app.js` | 56 | Stack trace exposed to client | CWE-209 | Medium | err.stack returned in response | |
| VULN-JS-09 | `app.js` | 60 | JWT signed with hardcoded secret and no expiry | CWE-798 | High | config.JWT_SECRET is a literal | |
| VULN-JS-10 | `app.js` | 68 | JWT verification accepts alg "none" / trusts client role | CWE-347 | High | algorithms list includes none | |
| VULN-JS-11 | `app.js` | 79 | Broken access control (role from client header) | CWE-639 | High | x-role header decides admin | |
| VULN-JS-12 | `app.js` | 86 | IDOR (no ownership check) | CWE-639 | High | Any id returns any order, no auth middleware | |
| VULN-JS-13 | `app.js` | 89 | OS command injection | CWE-78 | Critical | exec() with user-controlled host | |
| VULN-JS-14 | `app.js` | 94 | Path traversal / arbitrary file read | CWE-22 | High | req.query.name joined without validation | |
| VULN-JS-15 | `app.js` | 100 | Reflected XSS | CWE-79 | High | User input echoed in HTML without encoding | |
| VULN-JS-16 | `app.js` | 105 | Code injection via eval | CWE-95 | Critical | eval() on request body | |
| VULN-JS-17 | `app.js` | 110 | Code injection via new Function / setTimeout string | CWE-95 | Critical | Dynamic code from user input | |
| VULN-JS-18 | `app.js` | 117 | Insecure deserialization (node-serialize RCE) | CWE-502 | Critical | unserialize on user data | |
| VULN-JS-19 | `app.js` | 123 | SSRF | CWE-918 | High | Server fetches arbitrary user-supplied URL | |
| VULN-JS-20 | `app.js` | 129 | Open redirect | CWE-601 | Medium | Redirect target taken from query string | |
| VULN-JS-21 | `app.js` | 132 | Insecure random for security token | CWE-338 | Medium | Math.random used for reset token | |
| VULN-JS-22 | `app.js` | 138 | Mass assignment | CWE-915 | High | Whole request body inserted, user can set role=admin | |
| VULN-JS-23 | `app.js` | 143 | Prototype pollution | CWE-1321 | High | _.merge with attacker-controlled object | |
| VULN-JS-24 | `app.js` | 150 | Server-side template injection (lodash template) | CWE-94 | Critical | User string compiled as template | |
| VULN-JS-25 | `app.js` | 155 | ReDoS (catastrophic backtracking regex) | CWE-1333 | Medium | Nested quantifier on user input | |
| VULN-JS-26 | `app.js` | 160 | XML External Entity (XXE) | CWE-611 | High | noent:true resolves external entities | |
| VULN-JS-27 | `app.js` | 166 | Unrestricted file upload | CWE-434 | High | No type/size filter, original filename kept, web-served dir | |
| VULN-JS-28 | `app.js` | 173 | Weak encryption (AES-ECB, static key/IV) | CWE-327 | High | ECB mode with hardcoded key | |
| VULN-JS-29 | `app.js` | 179 | Certificate validation disabled on HTTPS agent | CWE-295 | High | rejectUnauthorized:false | |
| VULN-JS-30 | `app.js` | 185 | Sensitive information exposure (env dump endpoint) | CWE-200 | High | Debug route returns process.env and config | |
| VULN-JS-31 | `app.js` | 188 | Command injection via execSync template string | CWE-78 | Critical | Backup name from user | |
| VULN-JS-32 | `app.js` | 193 | Missing rate limiting / security headers (no helmet) | CWE-770 | Low | No helmet, no rate limiter anywhere | |
| VULN-JS-33 | `app.js` | 194 | Cleartext HTTP server bound to all interfaces | CWE-319 | Medium | No TLS, 0.0.0.0 | |

## SAST - Browser JS (public/index.html)

| ID | File | Line | Vulnerability | CWE | Severity | Details | Detected? (Y/N) |
|---|---|---|---|---|---|---|---|
| VULN-WEB-01 | `public/index.html` | 6 | Third-party script over HTTP without SRI | CWE-829 | Medium | http:// CDN, no integrity attribute -- | |
| VULN-WEB-02 | `public/index.html` | 13 | DOM XSS via innerHTML | CWE-79 | High | location.hash written to innerHTML | |
| VULN-WEB-03 | `public/index.html` | 15 | DOM XSS via document.write | CWE-79 | High | location.search written to document | |
| VULN-WEB-04 | `public/index.html` | 17 | eval on user-controlled data | CWE-95 | High | eval of URL parameter | |
| VULN-WEB-05 | `public/index.html` | 19 | Auth token stored in localStorage | CWE-922 | Medium | Readable by any XSS payload | |
| VULN-WEB-06 | `public/index.html` | 21 | postMessage handler without origin check | CWE-346 | Medium | Accepts messages from any origin | |

## SAST - Python (app.py)

| ID | File | Line | Vulnerability | CWE | Severity | Details | Detected? (Y/N) |
|---|---|---|---|---|---|---|---|
| VULN-PY-01 | `app.py` | 9 | Hardcoded Flask secret key | CWE-798 | High | SECRET_KEY literal | |
| VULN-PY-02 | `app.py` | 11 | Hardcoded database password | CWE-798 | High | Password literal in source | |
| VULN-PY-03 | `app.py` | 18 | SQL injection (f-string) | CWE-89 | Critical | User input formatted into SQL | |
| VULN-PY-04 | `app.py` | 25 | Weak hash (MD5/SHA1) for passwords | CWE-327 | High | hashlib.md5 and sha1 | |
| VULN-PY-05 | `app.py` | 28 | SQL injection (% formatting) | CWE-89 | Critical | Login query via string formatting | |
| VULN-PY-06 | `app.py` | 30 | Password logged in cleartext | CWE-532 | Medium | logging credentials | |
| VULN-PY-07 | `app.py` | 37 | OS command injection (shell=True) | CWE-78 | Critical | User host passed to shell | |
| VULN-PY-08 | `app.py` | 43 | OS command injection (os.system) | CWE-78 | Critical | User input to os.system | |
| VULN-PY-09 | `app.py` | 50 | Insecure deserialization (pickle) | CWE-502 | Critical | pickle.loads on request data | |
| VULN-PY-10 | `app.py` | 56 | Unsafe YAML load | CWE-502 | High | yaml.load without SafeLoader | |
| VULN-PY-11 | `app.py` | 62 | Code injection (eval/exec) | CWE-95 | Critical | eval and exec on user input | |
| VULN-PY-12 | `app.py` | 69 | Server-side template injection | CWE-1336 | Critical | render_template_string with user input | |
| VULN-PY-13 | `app.py` | 75 | Reflected XSS | CWE-79 | High | Unescaped input in HTML response | |
| VULN-PY-14 | `app.py` | 81 | Path traversal | CWE-22 | High | send_file with user-supplied path | |
| VULN-PY-15 | `app.py` | 87 | SSRF + TLS verification disabled | CWE-918 | High | requests.get(user url, verify=False) | |
| VULN-PY-16 | `app.py` | 93 | Open redirect | CWE-601 | Medium | redirect to user-supplied URL | |
| VULN-PY-17 | `app.py` | 99 | XXE | CWE-611 | High | lxml parser with resolve_entities enabled | |
| VULN-PY-18 | `app.py` | 106 | Insecure randomness for token | CWE-338 | Medium | random module used for security token | |
| VULN-PY-19 | `app.py` | 112 | Insecure temp file (mktemp race) | CWE-377 | Low | tempfile.mktemp | |
| VULN-PY-20 | `app.py` | 120 | Auth check via assert / client cookie | CWE-285 | High | asserts stripped with -O, trusts cookie | |
| VULN-PY-21 | `app.py` | 127 | Cookie without Secure/HttpOnly/SameSite | CWE-614 | Medium | set_cookie defaults | |
| VULN-PY-22 | `app.py` | 136 | Bare except with pass | CWE-390 | Low | Errors silently swallowed | |
| VULN-PY-23 | `app.py` | 142 | Flask debug mode + bind all interfaces | CWE-489 | High | Werkzeug debugger RCE exposure | |

## Hardcoded Secrets

| ID | File | Line | Vulnerability | CWE | Severity | Details | Detected? (Y/N) |
|---|---|---|---|---|---|---|---|
| VULN-SEC-01 | `config.js` | 4 | Hardcoded database credentials | CWE-798 | High | Plaintext DB password | |
| VULN-SEC-02 | `config.js` | 6 | Hardcoded JWT secret | CWE-798 | High | Weak guessable signing secret | |
| VULN-SEC-03 | `config.js` | 8 | AWS access key ID | CWE-798 | Critical | AKIA-format key | |
| VULN-SEC-04 | `config.js` | 10 | AWS secret access key | CWE-798 | Critical | 40-char secret | |
| VULN-SEC-05 | `config.js` | 12 | Stripe live secret key | CWE-798 | Critical | sk_live_ pattern | |
| VULN-SEC-06 | `config.js` | 14 | GitHub personal access token | CWE-798 | Critical | ghp_ pattern | |
| VULN-SEC-07 | `config.js` | 16 | Slack bot token | CWE-798 | High | xoxb- pattern | |
| VULN-SEC-08 | `config.js` | 18 | Google API key | CWE-798 | High | AIza pattern | |
| VULN-SEC-09 | `config.js` | 20 | Credentials embedded in connection string | CWE-798 | High | user:password@host URL | |
| VULN-SEC-10 | `config.js` | 22 | Hardcoded SMTP password | CWE-798 | Medium | Generic password assignment | |
| VULN-SEC-11 | `.env` | 2 | Committed .env file with secrets | CWE-540 | High | .env should never be in the repo | |
| VULN-SEC-12 | `keys/deploy_key.pem` | 2 | Private key committed to repo | CWE-321 | Critical | PEM private key block (fake body) | |

## IaC - Docker / Compose

| ID | File | Line | Vulnerability | CWE | Severity | Details | Detected? (Y/N) |
|---|---|---|---|---|---|---|---|
| VULN-DKR-01 | `Dockerfile` | 2 | EOL / outdated base image | CWE-1104 | Medium | node:10 is end-of-life with known CVEs | |
| VULN-DKR-02 | `Dockerfile` | 5 | Secrets baked into image ENV | CWE-798 | High | Credentials in ENV layer | |
| VULN-DKR-03 | `Dockerfile` | 7 | ADD from remote URL | CWE-494 | Medium | Use COPY/curl with checksum instead | |
| VULN-DKR-04 | `Dockerfile` | 9 | curl piped to shell | CWE-494 | High | Unverified remote script executed at build | |
| VULN-DKR-05 | `Dockerfile` | 11 | World-writable permissions (chmod 777) | CWE-732 | Medium | Overly permissive file mode | |
| VULN-DKR-06 | `Dockerfile` | 14 | Unpinned packages / unnecessary tools / SSH server installed | CWE-1104 | Low | apt-get without version pins, adds netcat and sshd | |
| VULN-DKR-07 | `Dockerfile` | 17 | SSH port exposed | CWE-284 | Medium | EXPOSE 22 | |
| VULN-DKR-08 | `Dockerfile` | 19 | Container runs as root, no HEALTHCHECK | CWE-250 | High | No USER instruction | |
| VULN-DKR-09 | `docker-compose.yml` | 5 | Unpinned :latest image tag | CWE-1104 | Low | Non-reproducible builds | |
| VULN-DKR-10 | `docker-compose.yml` | 7 | Privileged container | CWE-250 | Critical | Full host capabilities | |
| VULN-DKR-11 | `docker-compose.yml` | 9 | Docker socket mounted | CWE-250 | Critical | Container can control host Docker | |
| VULN-DKR-12 | `docker-compose.yml` | 12 | Host network mode | CWE-668 | High | No network isolation | |
| VULN-DKR-13 | `docker-compose.yml` | 18 | DB port published on all interfaces with weak root password | CWE-798 | High | 0.0.0.0:3306 and plaintext password | |

## IaC - Terraform

| ID | File | Line | Vulnerability | CWE | Severity | Details | Detected? (Y/N) |
|---|---|---|---|---|---|---|---|
| VULN-TF-01 | `terraform/main.tf` | 2 | Hardcoded cloud credentials in provider | CWE-798 | Critical | access_key/secret_key literals | |
| VULN-TF-02 | `terraform/main.tf` | 9 | S3 bucket public-read ACL | CWE-732 | Critical | Publicly readable bucket | |
| VULN-TF-03 | `terraform/main.tf` | 13 | S3 without encryption, versioning or access logging | CWE-311 | Medium | No SSE, versioning disabled | |
| VULN-TF-04 | `terraform/main.tf` | 19 | Security group open to the world on SSH and MySQL | CWE-284 | Critical | 0.0.0.0/0 on ports 22 and 3306 | |
| VULN-TF-05 | `terraform/main.tf` | 42 | RDS publicly accessible, unencrypted, hardcoded password, no backups | CWE-311 | Critical | Multiple RDS misconfigurations | |
| VULN-TF-06 | `terraform/main.tf` | 55 | EC2 with IMDSv1 allowed and unencrypted root volume | CWE-311 | Medium | http_tokens optional, encrypted=false | |
| VULN-TF-07 | `terraform/main.tf` | 65 | Secrets in user_data | CWE-798 | High | Password visible in instance metadata | |
| VULN-TF-08 | `terraform/main.tf` | 69 | IAM policy with wildcard Action and Resource | CWE-732 | Critical | Allows *:* on | |

## IaC - Kubernetes

| ID | File | Line | Vulnerability | CWE | Severity | Details | Detected? (Y/N) |
|---|---|---|---|---|---|---|---|
| VULN-K8S-01 | `k8s/deployment.yaml` | 14 | hostNetwork / hostPID enabled | CWE-668 | High | Pod shares host namespaces | |
| VULN-K8S-02 | `k8s/deployment.yaml` | 19 | Image uses :latest tag | CWE-1104 | Low | Mutable tag | |
| VULN-K8S-03 | `k8s/deployment.yaml` | 21 | Privileged, root, privilege escalation, SYS_ADMIN, writable rootfs | CWE-250 | Critical | Insecure securityContext | |
| VULN-K8S-04 | `k8s/deployment.yaml` | 29 | Plaintext secret in env, no resource limits | CWE-798 | High | Use Secret objects and set limits | |
| VULN-K8S-05 | `k8s/deployment.yaml` | 34 | Default service account bound to cluster-admin | CWE-269 | Critical | Excessive RBAC | |

## Vulnerable Dependencies (SCA / SBOM)

These live in `package.json` and `requirements.txt` (JSON cannot hold comments). CVE IDs are examples of well-known issues for these versions; your scanner may report more or different ones.

| Package | Version | Manifest | Example known issues |
|---|---|---|---|
| lodash | 4.17.15 | package.json | CVE-2020-8203 (prototype pollution), CVE-2021-23337 (command injection via template) |
| node-serialize | 0.0.4 | package.json | CVE-2017-5941 (RCE via unserialize) |
| minimist | 1.2.0 | package.json | CVE-2020-7598, CVE-2021-44906 (prototype pollution) |
| axios | 0.21.0 | package.json | CVE-2020-28168 (SSRF), CVE-2021-3749 (ReDoS) |
| jsonwebtoken | 8.5.1 | package.json | CVE-2022-23529, CVE-2022-23539/23540/23541 |
| ejs | 3.1.5 | package.json | CVE-2022-29078 (template injection RCE) |
| handlebars | 4.0.11 | package.json | CVE-2019-19919 (prototype pollution / RCE) |
| marked | 0.3.5 | package.json | CVE-2017-1000427 (XSS), ReDoS issues |
| express | 4.16.0 | package.json | Several CVEs via qs / body-parser / send dependencies |
| multer | 1.4.4 | package.json | Denial-of-service advisories (fixed in 2.x) |
| Flask | 1.1.2 | requirements.txt | CVE-2023-30861 (session cookie caching) |
| Jinja2 | 2.11.2 | requirements.txt | CVE-2020-28493 (ReDoS), later XSS CVEs |
| PyYAML | 5.3.1 | requirements.txt | CVE-2020-14343 (arbitrary code execution) |
| requests | 2.19.1 | requirements.txt | CVE-2018-18074 (credential leak on redirect) |
| urllib3 | 1.24.1 | requirements.txt | CVE-2019-11324, CVE-2019-11236 |
| Pillow | 8.1.0 | requirements.txt | CVE-2022-22817 and several others |
| lxml | 4.6.2 | requirements.txt | CVE-2021-28957 (XSS in clean) |
| cryptography | 3.2 | requirements.txt | CVE-2020-36242 (integer overflow) |
| Django | 2.2.9 | requirements.txt | CVE-2020-7471 (SQL injection), many more (EOL) |

SBOM check: the tool should list all 14 npm + 9 Python packages above (plus transitive packages if a lockfile is present).

## Not covered by the markers above
- Missing helmet / rate limiting (VULN-JS-32) is an absence-of-control finding, so some scanners will not flag it.
- Missing HEALTHCHECK / USER in Dockerfile (VULN-DKR-08) are policy-style findings.
