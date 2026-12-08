// INTENTIONALLY VULNERABLE demo app for SAST scanner testing. NEVER deploy or run on a real network.
const express = require('express');
const mysql = require('mysql');
const https = require('https');
const { exec, execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const serialize = require('node-serialize');
const axios = require('axios');
const _ = require('lodash');
const libxmljs = require('libxmljs');
const multer = require('multer');
const cors = require('cors');
const session = require('express-session');
const config = require('./config');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// VULN-JS-01 | Permissive CORS with credentials | CWE-942 | Medium | Any origin allowed, credentials enabled
app.use(cors({ origin: '*', credentials: true }));

// VULN-JS-02 | Insecure session config | CWE-614 | Medium | Hardcoded secret, secure=false, httpOnly=false
app.use(session({ secret: 'keyboard cat', resave: true, saveUninitialized: true, cookie: { secure: false, httpOnly: false } }));

// VULN-JS-03 | TLS certificate validation disabled globally | CWE-295 | High | NODE_TLS_REJECT_UNAUTHORIZED=0
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const db = mysql.createConnection({
  host: config.DB_HOST,
  user: config.DB_USER,
  password: config.DB_PASSWORD,
  database: 'shop'
});

// VULN-JS-04 | SQL injection (string concatenation) | CWE-89 | Critical | req.query.id concatenated into query
app.get('/user', (req, res) => {
  const q = "SELECT * FROM users WHERE id = '" + req.query.id + "'";
  db.query(q, (err, rows) => res.json(rows));
});

app.post('/login', (req, res) => {
  // VULN-JS-05 | Weak password hashing (MD5) | CWE-327 | High | MD5 is broken for passwords
  const hash = crypto.createHash('md5').update(req.body.password).digest('hex');
  // VULN-JS-06 | SQL injection (template literal) enabling auth bypass | CWE-89 | Critical | Login query built from user input
  const q = `SELECT * FROM users WHERE username='${req.body.username}' AND password='${hash}'`;
  // VULN-JS-07 | Sensitive data written to logs | CWE-532 | Medium | Plaintext password logged
  console.log('Login attempt', req.body.username, req.body.password);
  db.query(q, (err, rows) => {
    if (err) {
      // VULN-JS-08 | Stack trace exposed to client | CWE-209 | Medium | err.stack returned in response
      return res.status(500).send(err.stack);
    }
    if (rows.length) {
      // VULN-JS-09 | JWT signed with hardcoded secret and no expiry | CWE-798 | High | config.JWT_SECRET is a literal
      const token = jwt.sign({ user: rows[0].username, role: rows[0].role }, config.JWT_SECRET);
      return res.json({ token });
    }
    res.status(401).json({ error: 'bad credentials' });
  });
});

// VULN-JS-10 | JWT verification accepts alg "none" / trusts client role | CWE-347 | High | algorithms list includes none
function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    req.user = jwt.verify(token, config.JWT_SECRET, { algorithms: ['HS256', 'none'] });
    next();
  } catch (e) {
    res.status(401).end();
  }
}

// VULN-JS-11 | Broken access control (role from client header) | CWE-639 | High | x-role header decides admin
app.get('/admin', (req, res) => {
  if (req.headers['x-role'] === 'admin') return res.json({ secret: 'all user data' });
  res.status(403).end();
});

const orders = { 1: { owner: 'alice', total: 99 }, 2: { owner: 'bob', total: 49 } };
// VULN-JS-12 | IDOR (no ownership check) | CWE-639 | High | Any id returns any order, no auth middleware
app.get('/api/orders/:id', (req, res) => res.json(orders[req.params.id]));

// VULN-JS-13 | OS command injection | CWE-78 | Critical | exec() with user-controlled host
app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, stdout) => res.send(stdout));
});

// VULN-JS-14 | Path traversal / arbitrary file read | CWE-22 | High | req.query.name joined without validation
app.get('/download', (req, res) => {
  const p = path.join(__dirname, 'files', req.query.name);
  res.send(fs.readFileSync(p, 'utf8'));
});

// VULN-JS-15 | Reflected XSS | CWE-79 | High | User input echoed in HTML without encoding
app.get('/search', (req, res) => {
  res.send('<h1>Results for ' + req.query.q + '</h1>');
});

// VULN-JS-16 | Code injection via eval | CWE-95 | Critical | eval() on request body
app.post('/calc', (req, res) => {
  res.json({ result: eval(req.body.expression) });
});

// VULN-JS-17 | Code injection via new Function / setTimeout string | CWE-95 | Critical | Dynamic code from user input
app.post('/run', (req, res) => {
  const fn = new Function('return ' + req.body.code);
  setTimeout(req.body.code, 10);
  res.json({ out: fn() });
});

// VULN-JS-18 | Insecure deserialization (node-serialize RCE) | CWE-502 | Critical | unserialize on user data
app.post('/profile', (req, res) => {
  const obj = serialize.unserialize(req.body.data);
  res.json(obj);
});

// VULN-JS-19 | SSRF | CWE-918 | High | Server fetches arbitrary user-supplied URL
app.get('/fetch', async (req, res) => {
  const r = await axios.get(req.query.url);
  res.send(r.data);
});

// VULN-JS-20 | Open redirect | CWE-601 | Medium | Redirect target taken from query string
app.get('/go', (req, res) => res.redirect(req.query.next));

// VULN-JS-21 | Insecure random for security token | CWE-338 | Medium | Math.random used for reset token
app.post('/reset', (req, res) => {
  const token = Math.random().toString(36).substring(2);
  res.json({ token });
});

// VULN-JS-22 | Mass assignment | CWE-915 | High | Whole request body inserted, user can set role=admin
app.post('/register', (req, res) => {
  db.query('INSERT INTO users SET ?', req.body, () => res.json({ ok: true }));
});

// VULN-JS-23 | Prototype pollution | CWE-1321 | High | _.merge with attacker-controlled object
app.post('/settings', (req, res) => {
  const defaults = {};
  _.merge(defaults, req.body);
  res.json(defaults);
});

// VULN-JS-24 | Server-side template injection (lodash template) | CWE-94 | Critical | User string compiled as template
app.get('/greet', (req, res) => {
  res.send(_.template(req.query.tpl)({ name: 'guest' }));
});

// VULN-JS-25 | ReDoS (catastrophic backtracking regex) | CWE-1333 | Medium | Nested quantifier on user input
app.get('/validate', (req, res) => {
  res.json({ valid: /^(a+)+$/.test(req.query.input) });
});

// VULN-JS-26 | XML External Entity (XXE) | CWE-611 | High | noent:true resolves external entities
app.post('/xml', (req, res) => {
  const doc = libxmljs.parseXml(req.body.xml, { noent: true });
  res.send(doc.toString());
});

// VULN-JS-27 | Unrestricted file upload | CWE-434 | High | No type/size filter, original filename kept, web-served dir
const upload = multer({ dest: 'public/uploads/', storage: multer.diskStorage({
  destination: 'public/uploads/',
  filename: (req, file, cb) => cb(null, file.originalname)
}) });
app.post('/upload', upload.single('file'), (req, res) => res.json({ saved: req.file.path }));

// VULN-JS-28 | Weak encryption (AES-ECB, static key/IV) | CWE-327 | High | ECB mode with hardcoded key
app.post('/encrypt', (req, res) => {
  const cipher = crypto.createCipheriv('aes-128-ecb', Buffer.from('0123456789abcdef'), null);
  res.json({ data: cipher.update(req.body.text, 'utf8', 'hex') + cipher.final('hex') });
});

// VULN-JS-29 | Certificate validation disabled on HTTPS agent | CWE-295 | High | rejectUnauthorized:false
app.get('/partner', (req, res) => {
  const agent = new https.Agent({ rejectUnauthorized: false });
  axios.get('https://partner.internal/api', { httpsAgent: agent }).then(r => res.json(r.data));
});

// VULN-JS-30 | Sensitive information exposure (env dump endpoint) | CWE-200 | High | Debug route returns process.env and config
app.get('/debug/env', (req, res) => res.json({ env: process.env, config }));

// VULN-JS-31 | Command injection via execSync template string | CWE-78 | Critical | Backup name from user
app.post('/backup', (req, res) => {
  res.send(execSync(`tar -czf /tmp/${req.body.name}.tgz ./data`).toString());
});

// VULN-JS-32 | Missing rate limiting / security headers (no helmet) | CWE-770 | Low | No helmet, no rate limiter anywhere
// VULN-JS-33 | Cleartext HTTP server bound to all interfaces | CWE-319 | Medium | No TLS, 0.0.0.0
app.listen(3000, '0.0.0.0', () => console.log('listening on 3000'));
