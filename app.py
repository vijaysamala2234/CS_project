import os
import sqlite3
import time
from datetime import datetime

from flask import Flask, flash, g, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-me-in-production")

DB = "monitor.db"
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin123")
WINDOW = 600          # look-back window in seconds (10 min)
MAX_USER_FAILS = 5    # failed attempts per username before lockout
MAX_IP_FAILS = 10     # failed attempts per IP before it is flagged suspicious


# ---------- database ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    with sqlite3.connect(DB) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS attempts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL, username TEXT, ip TEXT,
            success INTEGER, reason TEXT, ua TEXT);
        """)


def log_attempt(username, success, reason):
    db().execute(
        "INSERT INTO attempts(ts,username,ip,success,reason,ua) VALUES(?,?,?,?,?,?)",
        (time.time(), username, request.remote_addr, int(success), reason,
         request.headers.get("User-Agent", "")[:200]))
    db().commit()


def recent_fail_times(col, value):
    """Timestamps of genuine failed attempts (not lockout rejections) in the window."""
    rows = db().execute(
        f"SELECT ts FROM attempts WHERE {col}=? AND success=0 AND reason!='locked' "
        "AND ts>? ORDER BY ts", (value, time.time() - WINDOW)).fetchall()
    return [r["ts"] for r in rows]


def lock_remaining(username):
    fails = recent_fail_times("username", username)
    if len(fails) >= MAX_USER_FAILS:
        return int(fails[0] + WINDOW - time.time())
    return 0


# ---------- templates ----------
BASE = """
<!doctype html><title>Login Monitor</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#222}
 input,button{padding:.5rem;margin:.25rem 0;font-size:1rem}
 table{border-collapse:collapse;width:100%;font-size:.9rem}
 th,td{border-bottom:1px solid #ddd;padding:.4rem;text-align:left}
 .cards{display:flex;gap:1rem;flex-wrap:wrap}
 .card{flex:1;min-width:120px;padding:1rem;border:1px solid #ddd;border-radius:8px}
 .card b{font-size:1.6rem;display:block}
 .bad{color:#b00020}.ok{color:#0a7a2f}.warn{background:#fff3cd;padding:.5rem;border-radius:6px}
</style>
{% for m in get_flashed_messages() %}<p class="warn">{{m}}</p>{% endfor %}
"""

LOGIN_PAGE = BASE + """
<h2>{{title}}</h2>
<form method="post">
 <input name="username" placeholder="Username" required><br>
 <input name="password" type="password" placeholder="Password" required><br>
 <button>{{title}}</button>
</form>
<p><a href="{{ url_for('register') }}">Register</a> · <a href="{{ url_for('login') }}">Login</a>
 · <a href="{{ url_for('admin') }}">Admin</a></p>
"""

WELCOME = BASE + "<h2>Welcome, {{user}}!</h2><p>Login successful.</p><a href='/logout'>Logout</a>"

ADMIN_LOGIN = BASE + """
<h2>Admin login</h2>
<form method="post"><input name="password" type="password" placeholder="Admin password" required>
<button>Enter</button></form>
"""

DASH = BASE + """
<h2>Login Monitoring Dashboard</h2>
<p>Window: last {{window//60}} min · lockout after {{mu}} fails/user · IP flagged at {{mi}} fails</p>
<div class="cards">
 <div class="card">Total<b>{{s.total}}</b></div>
 <div class="card">Successful<b class="ok">{{s.ok}}</b></div>
 <div class="card">Failed<b class="bad">{{s.fail}}</b></div>
 <div class="card">Locked out<b>{{s.locked}}</b></div>
</div>

<h3>Suspicious IPs (possible brute force)</h3>
<table><tr><th>IP</th><th>Failures</th><th>Usernames tried</th></tr>
{% for r in sus %}<tr><td>{{r.ip}}</td><td class="bad">{{r.n}}</td><td>{{r.users}}</td></tr>
{% else %}<tr><td colspan=3>None detected</td></tr>{% endfor %}</table>

<h3>Currently locked accounts</h3>
<table><tr><th>Username</th><th>Unlocks in</th></tr>
{% for u,secs in locked %}<tr><td>{{u}}</td><td>{{secs//60}}m {{secs%60}}s</td></tr>
{% else %}<tr><td colspan=2>None</td></tr>{% endfor %}</table>

<h3>Recent attempts</h3>
<table><tr><th>Time</th><th>User</th><th>IP</th><th>Result</th><th>Reason</th></tr>
{% for a in rows %}<tr>
 <td>{{a.t}}</td><td>{{a.username}}</td><td>{{a.ip}}</td>
 <td class="{{'ok' if a.success else 'bad'}}">{{'success' if a.success else 'fail'}}</td>
 <td>{{a.reason}}</td></tr>{% endfor %}</table>
<p><a href="/admin/logout">Admin logout</a> · <meta http-equiv="refresh" content="15"> auto-refreshes every 15s</p>
"""


# ---------- user routes ----------
@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]

        remaining = lock_remaining(username)
        if remaining > 0:
            log_attempt(username, False, "locked")
            flash(f"Account locked. Try again in {remaining // 60}m {remaining % 60}s.")
            return render_template_string(LOGIN_PAGE, title="Login")

        user = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user["pw_hash"], password):
            log_attempt(username, True, "ok")
            session["user"] = username
            return render_template_string(WELCOME, user=username)

        reason = "bad_password" if user else "unknown_user"
        log_attempt(username, False, reason)
        left = MAX_USER_FAILS - len(recent_fail_times("username", username))
        # same message for both cases so attackers can't enumerate usernames
        flash("Invalid credentials." + (f" {left} attempts left." if left > 0 else " Account locked."))
    return render_template_string(LOGIN_PAGE, title="Login")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        pw = request.form["password"]
        if len(pw) < 6:
            flash("Password must be at least 6 characters.")
        else:
            try:
                db().execute("INSERT INTO users VALUES(?,?)", (username, generate_password_hash(pw)))
                db().commit()
                flash("Registered. You can log in now.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Username already taken.")
    return render_template_string(LOGIN_PAGE, title="Register")


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))


# ---------- admin routes ----------
@app.route("/admin", methods=["GET", "POST"])
def admin():
    if request.method == "POST":
        if request.form["password"] == ADMIN_PASSWORD:
            session["admin"] = True
        else:
            flash("Wrong admin password.")
    if not session.get("admin"):
        return render_template_string(ADMIN_LOGIN)

    c = db()
    since = time.time() - WINDOW
    s = c.execute("""SELECT COUNT(*) total,
        COALESCE(SUM(success=1),0) ok,
        COALESCE(SUM(success=0 AND reason!='locked'),0) fail,
        COALESCE(SUM(reason='locked'),0) locked FROM attempts""").fetchone()

    sus = c.execute("""SELECT ip, COUNT(*) n, GROUP_CONCAT(DISTINCT username) users
        FROM attempts WHERE success=0 AND reason!='locked' AND ts>?
        GROUP BY ip HAVING n>=? ORDER BY n DESC""", (since, MAX_IP_FAILS)).fetchall()

    names = [r["username"] for r in c.execute(
        "SELECT DISTINCT username FROM attempts WHERE success=0 AND ts>?", (since,))]
    locked = [(n, lock_remaining(n)) for n in names if lock_remaining(n) > 0]

    rows = []
    for r in c.execute("SELECT * FROM attempts ORDER BY id DESC LIMIT 50"):
        d = dict(r)
        d["t"] = datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        rows.append(d)

    return render_template_string(DASH, s=s, sus=sus, locked=locked, rows=rows,
                                  window=WINDOW, mu=MAX_USER_FAILS, mi=MAX_IP_FAILS)


@app.route("/admin/logout")
def admin_logout():
    session.pop("admin", None)
    return redirect(url_for("admin"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)