import os, re, html, hashlib, secrets, subprocess, urllib.parse
from http.server import HTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie

APP_NAME = "Spam Email Detection"
HOST = "127.0.0.1"
PORT = 5000
MYSQL_EXE = r"C:\xampp\mysql\bin\mysql.exe"
MYSQL_USER = "root"
MYSQL_PASSWORD = ""
DB_NAME = "spam_email_detection_clean_fast"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
SESSIONS = {}

def mysql_cmd(sql, database=None, raw=False):
    exe = MYSQL_EXE if os.path.exists(MYSQL_EXE) else "mysql"
    cmd = [exe, "-u", MYSQL_USER, "--default-character-set=utf8mb4"]
    if MYSQL_PASSWORD:
        cmd.append(f"-p{MYSQL_PASSWORD}")
    if database:
        cmd.append(database)
    if raw:
        cmd += ["-N", "-B"]
    p = subprocess.run(cmd, input=sql, text=True, capture_output=True)
    if p.returncode != 0:
        raise Exception(p.stderr.strip() or p.stdout.strip())
    return p.stdout.strip()

def q(v):
    if v is None:
        return "NULL"
    return "'" + str(v).replace("\\", "\\\\").replace("'", "''") + "'"

def execsql(sql):
    return mysql_cmd(sql, DB_NAME)

def rows(sql):
    out = mysql_cmd(sql, DB_NAME, raw=True)
    if not out:
        return []
    return [line.split("\t") for line in out.splitlines()]

def one(sql):
    r = rows(sql)
    return r[0] if r else None

def sha(p):
    return hashlib.sha256((p or '').encode('utf-8')).hexdigest()

def esc(x):
    return html.escape(str(x or ''))

def init_db():
    mysql_cmd(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
    execsql("""
    CREATE TABLE IF NOT EXISTS users (
      user_id INT AUTO_INCREMENT PRIMARY KEY,
      full_name VARCHAR(120) NOT NULL,
      email VARCHAR(160) NOT NULL UNIQUE,
      password_hash VARCHAR(128) NOT NULL,
      role VARCHAR(30) DEFAULT 'user',
      status VARCHAR(30) DEFAULT 'active',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS spam_keywords (
      keyword_id INT AUTO_INCREMENT PRIMARY KEY,
      keyword VARCHAR(120) NOT NULL UNIQUE,
      weight INT NOT NULL DEFAULT 5,
      category VARCHAR(80) DEFAULT 'General',
      status VARCHAR(30) DEFAULT 'active',
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS email_checks (
      check_id INT AUTO_INCREMENT PRIMARY KEY,
      user_id INT NULL,
      subject VARCHAR(255),
      email_body TEXT,
      matched_keywords TEXT,
      spam_score INT DEFAULT 0,
      prediction VARCHAR(30),
      confidence INT DEFAULT 0,
      checked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS feedback (
      feedback_id INT AUTO_INCREMENT PRIMARY KEY,
      check_id INT NULL,
      user_id INT NULL,
      correct_label VARCHAR(30),
      comment TEXT,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS system_logs (
      log_id INT AUTO_INCREMENT PRIMARY KEY,
      user_id INT NULL,
      action VARCHAR(160),
      description TEXT,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    """)
    if not one("SELECT user_id FROM users WHERE email='admin@example.com' LIMIT 1"):
        execsql(f"INSERT INTO users(full_name,email,password_hash,role,status) VALUES('Administrator','admin@example.com',{q(sha('admin123'))},'admin','active')")
    default_keywords = [
        ('free',8,'Prize'),('winner',12,'Prize'),('won',8,'Prize'),('congratulations',8,'Prize'),('prize',12,'Prize'),
        ('lottery',12,'Prize'),('gift card',10,'Prize'),('claim now',12,'Urgent'),('click here',10,'Urgent'),
        ('act now',10,'Urgent'),('limited time',9,'Urgent'),('urgent',8,'Urgent'),('verify account',12,'Phishing'),
        ('account suspended',14,'Phishing'),('password',7,'Account'),('bank',8,'Financial'),('loan',7,'Financial'),
        ('investment',8,'Financial'),('crypto',8,'Financial'),('guaranteed',8,'Marketing'),('risk free',8,'Marketing'),
        ('discount',5,'Marketing'),('offer',5,'Marketing')
    ]
    for kw, wt, cat in default_keywords:
        execsql(f"INSERT IGNORE INTO spam_keywords(keyword,weight,category,status) VALUES({q(kw)},{wt},{q(cat)},'active')")

def normalize(text):
    text = (text or '').lower()
    text = re.sub(r'https?://\S+|www\.\S+', ' urltoken ', text)
    text = re.sub(r'[^a-z0-9@$%]+', ' ', text)
    return re.sub(r'\s+', ' ', text).strip()

def phrase_found(text, kw):
    kw = normalize(kw)
    if not kw:
        return False
    return re.search(r'(?<![a-z0-9])' + re.escape(kw) + r'(?![a-z0-9])', text) is not None

def detect_spam(subject, body):
    original = (subject or '') + ' ' + (body or '')
    text = normalize(original)
    score = 0
    matched = []
    for kw, wt in rows("SELECT keyword, weight FROM spam_keywords WHERE status='active'"):
        if phrase_found(text, kw):
            score += int(wt or 5)
            matched.append(kw)
    if re.search(r'\burltoken\b', text):
        score += 4; matched.append('link/url')
    if re.search(r'[$€£]\s?\d+|\b\d+\s?(usd|dollar|dollars)\b', text):
        score += 5; matched.append('money amount')
    if original.count('!') >= 3:
        score += 3; matched.append('many exclamation marks')
    if re.search(r'\b[A-Z]{5,}\b', original):
        score += 2; matched.append('uppercase words')
    prediction = 'SPAM' if score >= 10 else 'NOT SPAM'
    confidence = min(99, 65 + score * 3) if prediction == 'SPAM' else max(55, 95 - score)
    return prediction, score, confidence, ', '.join(dict.fromkeys(matched)) or 'None'

def log(uid, action, desc=''):
    try:
        execsql(f"INSERT INTO system_logs(user_id,action,description) VALUES({uid or 'NULL'},{q(action)},{q(desc)})")
    except Exception:
        pass

def layout(title, body, user=None, active=''):
    logged = bool(user)
    sidebar = ''
    shell = 'shell auth-shell' if not logged else 'shell'
    content = 'content auth-content' if not logged else 'content'
    if logged:
        def cls(x): return ' active' if active == x else ''
        sidebar = f'''
        <aside class="sidebar">
          <a class="nav{cls('dashboard')}" href="/dashboard">Dashboard</a>
          <a class="nav{cls('check')}" href="/check">Main Spam Form</a>
          <div class="nav-heading">Registration Dropdown</div>
          <a class="nav sub{cls('users')}" href="/users">Users Form</a>
          <a class="nav sub{cls('keywords')}" href="/keywords">Spam Keywords Form</a>
          <div class="nav-heading">Reports Dropdown</div>
          <a class="nav sub" href="/report/users">Users Report</a>
          <a class="nav sub" href="/report/email_checks">Email Checks Report</a>
          <a class="nav sub" href="/report/keywords">Spam Keywords Report</a>
          <a class="nav sub" href="/report/feedback">Feedback Report</a>
          <a class="nav sub" href="/report/logs">System Logs Report</a>
        </aside>'''
    right = f"{esc(user['name'])} | <a href='/logout'>Logout</a>" if logged else "<a href='/login'>Login</a>"
    return f'''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)} - {APP_NAME}</title><link rel="stylesheet" href="/static/css/style.css"></head>
<body><header class="topbar"><div class="brand">{APP_NAME}</div><div class="topright">{right}</div></header>
<div class="{shell}">{sidebar}<main class="{content}">{body}</main></div><script src="/static/js/script.js"></script></body></html>'''

def card(title, content):
    return f"<section class='card'><h2>{esc(title)}</h2>{content}</section>"

def field(name, label, value='', typ='text', placeholder='', required=False, form=None):
    form_attr = f" form='{form}'" if form else ''
    req = ' required' if required else ''
    return f"<div class='field'><label>{esc(label)}</label><input name='{name}' type='{typ}' value='{esc(value)}' placeholder='{esc(placeholder)}'{req}{form_attr}></div>"

def select(name, label, opts, selected='', form=None):
    form_attr = f" form='{form}'" if form else ''
    options = ''.join(f"<option value='{esc(v)}' {'selected' if str(v)==str(selected) else ''}>{esc(t)}</option>" for v,t in opts)
    return f"<div class='field'><label>{esc(label)}</label><select name='{name}'{form_attr}>{options}</select></div>"

def textarea(name, label, value='', placeholder=''):
    return f"<div class='field'><label>{esc(label)}</label><textarea name='{name}' placeholder='{esc(placeholder)}'>{esc(value)}</textarea></div>"

def button(txt, cls='btn'):
    return f"<button class='{cls}'>{esc(txt)}</button>"

def alert(msg, kind='danger'):
    return f"<div class='alert {kind}'>{esc(msg)}</div>"

def table(headers, data):
    h = ''.join(f'<th>{esc(x)}</th>' for x in headers)
    if data:
        b = ''.join('<tr>' + ''.join(f'<td>{esc(c)}</td>' for c in row) + '</tr>' for row in data)
    else:
        b = f"<tr><td colspan='{len(headers)}' class='empty'>No records found</td></tr>"
    return f"<div class='table-box'><table><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table></div>"

class App(BaseHTTPRequestHandler):
    def do_GET(self): self.route('GET')
    def do_POST(self): self.route('POST')
    def post(self):
        n = int(self.headers.get('Content-Length','0'))
        raw = self.rfile.read(n).decode('utf-8')
        return {k:v[0] for k,v in urllib.parse.parse_qs(raw).items()}
    def send_html(self, s):
        b = s.encode('utf-8')
        self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
    def redirect(self, url):
        self.send_response(302); self.send_header('Location', url); self.end_headers()
    def static(self, path):
        fp = os.path.join(STATIC_DIR, path.replace('/static/','',1))
        if not os.path.abspath(fp).startswith(STATIC_DIR) or not os.path.exists(fp):
            self.send_response(404); self.end_headers(); return
        ctype = 'text/css' if fp.endswith('.css') else 'application/javascript'
        data = open(fp,'rb').read()
        self.send_response(200); self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)
    def user(self):
        c = SimpleCookie(self.headers.get('Cookie'))
        sid = c.get('sid')
        return SESSIONS.get(sid.value) if sid else None
    def require(self):
        u = self.user()
        if not u: self.redirect('/login')
        return u
    def error(self, e):
        self.send_html(layout('Error', card('Error', alert(str(e))), self.user()))
    def route(self, method):
        path = urllib.parse.urlparse(self.path).path
        try:
            if path.startswith('/static/'): return self.static(path)
            if path == '/': return self.redirect('/dashboard' if self.user() else '/login')
            if path == '/login': return self.login(method)
            if path == '/logout': return self.logout()
            if path == '/forgot': return self.forgot(method)
            if path == '/dashboard': return self.dashboard()
            if path == '/check': return self.check(method)
            if path == '/feedback': return self.feedback(method)
            if path == '/users': return self.users(method)
            if path == '/keywords': return self.keywords(method)
            if path.startswith('/report/'): return self.report(path.split('/')[-1])
            return self.error('Page not found')
        except Exception as e:
            return self.error(e)
    def login(self, method):
        msg = ''; email = 'admin@example.com'
        if method == 'POST':
            f = self.post(); email = f.get('email','').strip(); pw = f.get('password','')
            r = one(f"SELECT user_id,full_name,role FROM users WHERE email={q(email)} AND password_hash={q(sha(pw))} AND status='active' LIMIT 1")
            if r:
                sid = secrets.token_hex(16); SESSIONS[sid] = {'id': r[0], 'name': r[1], 'role': r[2]}
                log(r[0], 'Login', email)
                self.send_response(302); self.send_header('Set-Cookie', f'sid={sid}; Path=/; HttpOnly'); self.send_header('Location','/dashboard'); self.end_headers(); return
            msg = alert('Invalid email or password')
        form = f"<form method='post' class='clean-form'>{field('email','Email',email,'email',required=True)}{field('password','Password','','password',required=True)}{button('Login')}<p class='small-link'><a href='/forgot'>Forgot password?</a></p></form>"
        self.send_html(layout('Login', card('Login Form', msg+form)))
    def logout(self):
        self.send_response(302); self.send_header('Set-Cookie','sid=; Path=/; Max-Age=0'); self.send_header('Location','/login'); self.end_headers()
    def forgot(self, method):
        msg = ''
        if method == 'POST':
            f = self.post(); email = f.get('email',''); pw = f.get('password','')
            if one(f"SELECT user_id FROM users WHERE email={q(email)}"):
                execsql(f"UPDATE users SET password_hash={q(sha(pw))} WHERE email={q(email)}"); msg = alert('Password reset successfully','success')
            else: msg = alert('Email not found')
        form = f"<form method='post' class='clean-form'>{field('email','Email','','email',required=True)}{field('password','New Password','','password',required=True)}{button('Reset Password')}</form>"
        self.send_html(layout('Forgot Password', card('Forgot Password', msg+form)))
    def dashboard(self):
        u = self.require();
        if not u: return
        stats = [('Users',one('SELECT COUNT(*) FROM users')[0]),('Checks',one('SELECT COUNT(*) FROM email_checks')[0]),('Spam',one("SELECT COUNT(*) FROM email_checks WHERE prediction='SPAM'")[0]),('Not Spam',one("SELECT COUNT(*) FROM email_checks WHERE prediction='NOT SPAM'")[0]),('Keywords',one('SELECT COUNT(*) FROM spam_keywords')[0])]
        scards = ''.join(f"<div class='stat'><b>{v}</b><span>{k}</span></div>" for k,v in stats)
        recent = rows('SELECT check_id,subject,prediction,spam_score,confidence,checked_at FROM email_checks ORDER BY check_id DESC LIMIT 6')
        self.send_html(layout('Dashboard', card('Dashboard', f"<div class='stats'>{scards}</div><h3>Recent Email Checks</h3>{table(['ID','Subject','Prediction','Score','Confidence','Date'],recent)}"), u, 'dashboard'))
    def check(self, method):
        u = self.require();
        if not u: return
        result = ''; subject = ''; body = ''
        if method == 'POST':
            f = self.post(); subject = f.get('subject',''); body = f.get('email_body','')
            pred, score, conf, matched = detect_spam(subject, body)
            execsql(f"INSERT INTO email_checks(user_id,subject,email_body,matched_keywords,spam_score,prediction,confidence) VALUES({u['id']},{q(subject)},{q(body)},{q(matched)},{score},{q(pred)},{conf})")
            cid = one(f"SELECT MAX(check_id) FROM email_checks WHERE user_id={u['id']}")[0]
            kind = 'spam' if pred == 'SPAM' else 'ham'
            result = f"<div class='result {kind}'><h3>Prediction: {pred}</h3><p>Score: <b>{score}</b> &nbsp; Confidence: <b>{conf}%</b></p><p>Matched: {esc(matched)}</p></div>"
            result += f"<form method='post' action='/feedback' class='feedback'><input type='hidden' name='check_id' value='{cid}'>{select('correct_label','Feedback Correct Label',[('SPAM','SPAM'),('NOT SPAM','NOT SPAM')],pred)}{field('comment','Comment','','text','Optional comment')}{button('Submit Feedback')}</form>"
        form = f"<form method='post' class='clean-form wide'>{field('subject','Email Subject',subject,'text','Example: Congratulations you won',True)}{textarea('email_body','Email Body',body,'Paste email message here...')}{button('Check Spam')}</form>{result}"
        self.send_html(layout('Main Spam Form', card('Main Spam Detection Form', form), u, 'check'))
    def feedback(self, method):
        u = self.require();
        if not u: return
        if method != 'POST': return self.redirect('/check')
        f = self.post(); cid = f.get('check_id','0'); label = f.get('correct_label',''); comment = f.get('comment','')
        if not cid.isdigit() or not one(f"SELECT check_id FROM email_checks WHERE check_id={cid}"):
            return self.error('Invalid feedback reference. Please check an email first.')
        execsql(f"INSERT INTO feedback(check_id,user_id,correct_label,comment) VALUES({cid},{u['id']},{q(label)},{q(comment)})")
        self.send_html(layout('Feedback', card('Feedback Saved', alert('Feedback saved successfully','success')+"<a class='btn-link' href='/check'>Back</a>"), u))
    def users(self, method):
        u = self.require();
        if not u: return
        msg = ''
        if method == 'POST':
            f = self.post(); action = f.get('action')
            if action == 'add':
                if not f.get('full_name') or not f.get('email'):
                    msg = alert('Full Name and Email are required')
                else:
                    pw = f.get('password') or '123456'
                    execsql(f"INSERT INTO users(full_name,email,password_hash,role,status) VALUES({q(f.get('full_name'))},{q(f.get('email'))},{q(sha(pw))},{q(f.get('role') or 'user')},{q(f.get('status') or 'active')})")
                    return self.redirect('/users')
            elif action == 'update':
                uid = f.get('user_id','')
                if not uid.isdigit():
                    msg = alert('Click Edit first, then save update.')
                else:
                    execsql(f"UPDATE users SET full_name={q(f.get('full_name'))}, email={q(f.get('email'))}, role={q(f.get('role') or 'user')}, status={q(f.get('status') or 'active')} WHERE user_id={int(uid)}")
                    if f.get('password'):
                        execsql(f"UPDATE users SET password_hash={q(sha(f.get('password')))} WHERE user_id={int(uid)}")
                    return self.redirect('/users')
            elif action == 'delete':
                uid = f.get('user_id','')
                if uid.isdigit():
                    execsql(f"DELETE FROM users WHERE user_id={int(uid)} AND email<>'admin@example.com'")
                return self.redirect('/users')
        form = """
        <form method="post" class="clean-form grid-form" id="userForm">
          <input type="hidden" name="action" id="user_action" value="add">
          <input type="hidden" name="user_id" id="user_id" value="">
          <div class="field"><label>Full Name</label><input name="full_name" id="user_full_name" type="text" required></div>
          <div class="field"><label>Email</label><input name="email" id="user_email" type="email" required></div>
          <div class="field"><label>Password</label><input name="password" id="user_password" type="password" placeholder="Required for add, optional for update"></div>
          <div class="field"><label>Role</label><select name="role" id="user_role"><option value="user">user</option><option value="admin">admin</option></select></div>
          <div class="field"><label>Status</label><select name="status" id="user_status"><option value="active">active</option><option value="inactive">inactive</option></select></div>
          <div class="form-actions"><button class="btn" id="user_submit">Add User</button><button type="button" class="btn light" onclick="resetUserForm()">Clear</button></div>
        </form>"""
        self.send_html(layout('Users', card('Users Form', msg+form+users_table(rows('SELECT user_id,full_name,email,role,status,created_at FROM users ORDER BY user_id DESC'))), u, 'users'))
    def keywords(self, method):
        u = self.require();
        if not u: return
        msg = ''
        if method == 'POST':
            f = self.post(); action = f.get('action')
            if action == 'add':
                if not f.get('keyword'):
                    msg = alert('Keyword is required')
                else:
                    execsql(f"INSERT INTO spam_keywords(keyword,weight,category,status) VALUES({q(f.get('keyword'))},{int(f.get('weight') or 5)},{q(f.get('category') or 'General')},{q(f.get('status') or 'active')})")
                    return self.redirect('/keywords')
            elif action == 'update':
                kid = f.get('keyword_id','')
                if not kid.isdigit():
                    msg = alert('Click Edit first, then save update.')
                else:
                    execsql(f"UPDATE spam_keywords SET keyword={q(f.get('keyword'))}, weight={int(f.get('weight') or 5)}, category={q(f.get('category') or 'General')}, status={q(f.get('status') or 'active')} WHERE keyword_id={int(kid)}")
                    return self.redirect('/keywords')
            elif action == 'delete':
                kid = f.get('keyword_id','')
                if kid.isdigit():
                    execsql(f"DELETE FROM spam_keywords WHERE keyword_id={int(kid)}")
                return self.redirect('/keywords')
        form = """
        <form method="post" class="clean-form grid-form" id="keywordForm">
          <input type="hidden" name="action" id="keyword_action" value="add">
          <input type="hidden" name="keyword_id" id="keyword_id" value="">
          <div class="field"><label>Keyword / Phrase</label><input name="keyword" id="keyword_text" type="text" placeholder="claim now" required></div>
          <div class="field"><label>Weight</label><input name="weight" id="keyword_weight" type="number" value="8" required></div>
          <div class="field"><label>Category</label><input name="category" id="keyword_category" type="text" value="General"></div>
          <div class="field"><label>Status</label><select name="status" id="keyword_status"><option value="active">active</option><option value="inactive">inactive</option></select></div>
          <div class="form-actions"><button class="btn" id="keyword_submit">Add Keyword</button><button type="button" class="btn light" onclick="resetKeywordForm()">Clear</button></div>
        </form>"""
        self.send_html(layout('Keywords', card('Spam Keywords Form', msg+form+keywords_table(rows('SELECT keyword_id,keyword,weight,category,status,created_at FROM spam_keywords ORDER BY keyword_id DESC'))), u, 'keywords'))
    def report(self, name):
        u = self.require();
        if not u: return
        if name == 'users': headers=['ID','Name','Email','Role','Status','Date']; data=rows('SELECT user_id,full_name,email,role,status,created_at FROM users ORDER BY user_id DESC')
        elif name == 'email_checks': headers=['ID','User','Subject','Matched','Score','Prediction','Confidence','Date']; data=rows('SELECT check_id,user_id,subject,matched_keywords,spam_score,prediction,confidence,checked_at FROM email_checks ORDER BY check_id DESC')
        elif name == 'keywords': headers=['ID','Keyword','Weight','Category','Status','Date']; data=rows('SELECT keyword_id,keyword,weight,category,status,created_at FROM spam_keywords ORDER BY keyword_id DESC')
        elif name == 'feedback': headers=['ID','Check','User','Correct Label','Comment','Date']; data=rows('SELECT feedback_id,check_id,user_id,correct_label,comment,created_at FROM feedback ORDER BY feedback_id DESC')
        else: headers=['ID','User','Action','Description','Date']; data=rows('SELECT log_id,user_id,action,description,created_at FROM system_logs ORDER BY log_id DESC')
        self.send_html(layout('Report', card(name.replace('_',' ').title()+' Report', table(headers,data)), u))

def js_arg(x):
    return esc(x).replace('\n', ' ').replace('\r', ' ')

def users_table(data):
    body = ''
    delete_forms = []
    for r in data:
        uid, name, email, role, status, dt = r
        fid = f'del_user_{uid}'
        delete_forms.append(f"<form id='{fid}' method='post'><input type='hidden' name='action' value='delete'><input type='hidden' name='user_id' value='{uid}'></form>")
        body += f"""
        <tr>
          <td>{uid}</td><td>{esc(name)}</td><td>{esc(email)}</td><td>{esc(role)}</td><td>{esc(status)}</td><td>{esc(dt)}</td>
          <td class='actions'>
            <button type='button' class='mini' onclick="editUser('{js_arg(uid)}','{js_arg(name)}','{js_arg(email)}','{js_arg(role)}','{js_arg(status)}')">Edit</button>
            <button form='{fid}' class='mini red' onclick='return confirmDelete()'>Delete</button>
          </td>
        </tr>"""
    empty = '<tr><td colspan="7" class="empty">No records found</td></tr>'
    return ''.join(delete_forms)+f"<div class='table-box'><table><thead><tr><th>ID</th><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Date</th><th>Actions</th></tr></thead><tbody>{body or empty}</tbody></table></div>"

def keywords_table(data):
    body = ''
    delete_forms = []
    for r in data:
        kid, kw, wt, cat, st, dt = r
        fid = f'del_keyword_{kid}'
        delete_forms.append(f"<form id='{fid}' method='post'><input type='hidden' name='action' value='delete'><input type='hidden' name='keyword_id' value='{kid}'></form>")
        body += f"""
        <tr>
          <td>{kid}</td><td>{esc(kw)}</td><td>{esc(wt)}</td><td>{esc(cat)}</td><td>{esc(st)}</td>
          <td class='actions'>
            <button type='button' class='mini' onclick="editKeyword('{js_arg(kid)}','{js_arg(kw)}','{js_arg(wt)}','{js_arg(cat)}','{js_arg(st)}')">Edit</button>
            <button form='{fid}' class='mini red' onclick='return confirmDelete()'>Delete</button>
          </td>
        </tr>"""
    empty = '<tr><td colspan="6" class="empty">No records found</td></tr>'
    return ''.join(delete_forms)+f"<div class='table-box'><table><thead><tr><th>ID</th><th>Keyword</th><th>Weight</th><th>Category</th><th>Status</th><th>Actions</th></tr></thead><tbody>{body or empty}</tbody></table></div>"

if __name__ == '__main__':
    init_db()
    print(f"{APP_NAME} running on http://{HOST}:{PORT}")
    HTTPServer((HOST, PORT), App).serve_forever()
