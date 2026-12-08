# INTENTIONALLY VULNERABLE Flask app for SAST scanner testing. NEVER deploy or run on a real network.
import os, sqlite3, subprocess, pickle, base64, hashlib, random, tempfile, logging
import yaml, requests
from flask import Flask, request, render_template_string, send_file, redirect, make_response
from lxml import etree

app = Flask(__name__)
# VULN-PY-01 | Hardcoded Flask secret key | CWE-798 | High | SECRET_KEY literal
app.config['SECRET_KEY'] = 'dev-secret-key-12345'
# VULN-PY-02 | Hardcoded database password | CWE-798 | High | Password literal in source
DB_PASSWORD = "Admin@123456"
conn = sqlite3.connect('app.db', check_same_thread=False)


@app.route('/user')
def user():
    # VULN-PY-03 | SQL injection (f-string) | CWE-89 | Critical | User input formatted into SQL
    cur = conn.execute(f"SELECT * FROM users WHERE name = '{request.args.get('name')}'")
    return str(cur.fetchall())


@app.route('/login', methods=['POST'])
def login():
    # VULN-PY-04 | Weak hash (MD5/SHA1) for passwords | CWE-327 | High | hashlib.md5 and sha1
    pw = hashlib.md5(request.form['password'].encode()).hexdigest()
    pw2 = hashlib.sha1(request.form['password'].encode()).hexdigest()
    # VULN-PY-05 | SQL injection (% formatting) | CWE-89 | Critical | Login query via string formatting
    q = "SELECT * FROM users WHERE name='%s' AND pw='%s'" % (request.form['username'], pw)
    # VULN-PY-06 | Password logged in cleartext | CWE-532 | Medium | logging credentials
    logging.info("login %s %s", request.form['username'], request.form['password'])
    return str(conn.execute(q).fetchall())


@app.route('/ping')
def ping():
    # VULN-PY-07 | OS command injection (shell=True) | CWE-78 | Critical | User host passed to shell
    return subprocess.check_output("ping -c 1 " + request.args['host'], shell=True)


@app.route('/sys')
def sysinfo():
    # VULN-PY-08 | OS command injection (os.system) | CWE-78 | Critical | User input to os.system
    os.system("nslookup " + request.args['d'])
    return "ok"


@app.route('/load', methods=['POST'])
def load():
    # VULN-PY-09 | Insecure deserialization (pickle) | CWE-502 | Critical | pickle.loads on request data
    return str(pickle.loads(base64.b64decode(request.form['data'])))


@app.route('/yaml', methods=['POST'])
def yml():
    # VULN-PY-10 | Unsafe YAML load | CWE-502 | High | yaml.load without SafeLoader
    return str(yaml.load(request.data, Loader=yaml.Loader))


@app.route('/eval')
def ev():
    # VULN-PY-11 | Code injection (eval/exec) | CWE-95 | Critical | eval and exec on user input
    exec(request.args.get('stmt', ''))
    return str(eval(request.args['expr']))


@app.route('/hello')
def hello():
    # VULN-PY-12 | Server-side template injection | CWE-1336 | Critical | render_template_string with user input
    return render_template_string("<h1>Hello " + request.args.get('name', '') + "</h1>")


@app.route('/echo')
def echo():
    # VULN-PY-13 | Reflected XSS | CWE-79 | High | Unescaped input in HTML response
    return make_response("<p>You said: " + request.args.get('msg', '') + "</p>")


@app.route('/file')
def file():
    # VULN-PY-14 | Path traversal | CWE-22 | High | send_file with user-supplied path
    return send_file(os.path.join('uploads', request.args['f']))


@app.route('/proxy')
def proxy():
    # VULN-PY-15 | SSRF + TLS verification disabled | CWE-918 | High | requests.get(user url, verify=False)
    return requests.get(request.args['url'], verify=False).text


@app.route('/next')
def nxt():
    # VULN-PY-16 | Open redirect | CWE-601 | Medium | redirect to user-supplied URL
    return redirect(request.args['url'])


@app.route('/xml', methods=['POST'])
def xml():
    # VULN-PY-17 | XXE | CWE-611 | High | lxml parser with resolve_entities enabled
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    return etree.tostring(etree.fromstring(request.data, parser))


@app.route('/token')
def token():
    # VULN-PY-18 | Insecure randomness for token | CWE-338 | Medium | random module used for security token
    return str(random.randint(100000, 999999))


@app.route('/tmp')
def tmp():
    # VULN-PY-19 | Insecure temp file (mktemp race) | CWE-377 | Low | tempfile.mktemp
    name = tempfile.mktemp()
    open(name, 'w').write(request.args.get('d', ''))
    return name


@app.route('/admin')
def admin():
    # VULN-PY-20 | Auth check via assert / client cookie | CWE-285 | High | asserts stripped with -O, trusts cookie
    assert request.cookies.get('is_admin') == 'true'
    return "admin panel"


@app.route('/cookie')
def cookie():
    # VULN-PY-21 | Cookie without Secure/HttpOnly/SameSite | CWE-614 | Medium | set_cookie defaults
    r = make_response("ok")
    r.set_cookie('session', request.args.get('s', ''), secure=False, httponly=False)
    return r


def swallow():
    try:
        os.remove('/tmp/x')
    # VULN-PY-22 | Bare except with pass | CWE-390 | Low | Errors silently swallowed
    except:
        pass


if __name__ == '__main__':
    # VULN-PY-23 | Flask debug mode + bind all interfaces | CWE-489 | High | Werkzeug debugger RCE exposure
    app.run(host='0.0.0.0', port=5000, debug=True)
