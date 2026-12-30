"""Books by age: Google sign-up, reader profiles and Connect YouTube.

Google tokens are used once, in memory, and never stored. YouTube data is deleted after 30 days.
"""
import base64, gzip, hashlib, html, json, os, re, secrets, sqlite3, time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response

env = os.environ.get
BASE_URL = env("BASE_URL", "http://localhost:8000").rstrip("/")
CLIENT_ID, CLIENT_SECRET = env("GOOGLE_CLIENT_ID", ""), env("GOOGLE_CLIENT_SECRET", "")
SITE_NAME, CONTACT = env("SITE_NAME", "Books by age"), env("CONTACT_EMAIL", "")
DB_PATH = env("DB_PATH", "/data/books.db")
AUTH_URL = env("GOOGLE_AUTH_URL", "https://accounts.google.com/o/oauth2/v2/auth")
TOKEN_URL = env("GOOGLE_TOKEN_URL", "https://oauth2.googleapis.com/token")
YT_API = env("YOUTUBE_API_URL", "https://www.googleapis.com/youtube/v3")
YT_SCOPE = "https://www.googleapis.com/auth/youtube.readonly"
SECURE = BASE_URL.startswith("https://")
SID, FLOW = ("__Host-sid", "__Host-flow") if SECURE else ("sid", "flow")
DAY = 86400
SESSION_DAYS, YT_DAYS, MAX_PROFILE, YT_PER_DAY = 30, 30, 200_000, 10
WEB = Path(__file__).resolve().parent.parent / "web"


# --- storage -----------------------------------------------------------------
def db():
    c = sqlite3.connect(DB_PATH, timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA secure_delete=ON")
    return c


def init_db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    c = db()
    c.executescript("""
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, sub TEXT UNIQUE NOT NULL, email TEXT, name TEXT,
      created INTEGER NOT NULL, profile TEXT NOT NULL DEFAULT '{}');
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS flows(state TEXT PRIMARY KEY, kind TEXT NOT NULL, verifier TEXT NOT NULL, nonce TEXT NOT NULL,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS youtube(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      channels TEXT NOT NULL, fetched INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS connects(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, at INTEGER NOT NULL);
    """)
    c.close()


def purge(c):
    now = int(time.time())
    c.execute("DELETE FROM sessions WHERE expires<?", (now,))
    c.execute("DELETE FROM flows WHERE expires<?", (now,))
    c.execute("DELETE FROM youtube WHERE fetched<?", (now - YT_DAYS * DAY,))
    c.execute("DELETE FROM connects WHERE at<?", (now - DAY,))


async def purge_forever():
    import asyncio
    while True:
        await asyncio.sleep(3600)
        c = db()
        try:
            purge(c)
        finally:
            c.close()


@asynccontextmanager
async def lifespan(app):
    import asyncio
    init_db()
    c = db(); purge(c); c.close()
    app.state.http = httpx.AsyncClient(timeout=15)
    task = asyncio.create_task(purge_forever())
    yield
    task.cancel()
    await app.state.http.aclose()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()


# --- safety headers ------------------------------------------------------------
def page_hashes():
    text = (WEB / "index.html").read_text("utf-8")
    out = []
    for attrs, body in re.findall(r"<script([^>]*)>([\s\S]*?)</script>", text):
        if "src=" not in attrs and "text/plain" not in attrs:
            out.append("'sha256-" + base64.b64encode(hashlib.sha256(body.encode()).digest()).decode() + "'")
    return " ".join(out)


CSP = ("default-src 'none'; script-src 'self' " + page_hashes() + "; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; form-action 'self'; "
       "base-uri 'none'; frame-ancestors 'none'")


@app.middleware("http")
async def headers(request: Request, call_next):
    # changes must come from this site's own pages
    if request.method not in ("GET", "HEAD"):
        o = request.headers.get("origin")
        if o != BASE_URL:
            return JSONResponse({"error": "bad_origin"}, 403)
    r = await call_next(request)
    r.headers["Content-Security-Policy"] = CSP
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if SECURE:
        r.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.url.path.startswith(("/api/", "/auth/")):
        r.headers["Cache-Control"] = "no-store"
    return r


# --- sessions ------------------------------------------------------------------
def current(request, c):
    t = request.cookies.get(SID)
    if not t:
        return None
    return c.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?",
                     (sha(t), int(time.time()))).fetchone()


def need(request, c):
    u = current(request, c)
    if not u:
        raise HTTPException(401, "signed_out")
    return u


def cookie(r, name, value, age):
    r.set_cookie(name, value, max_age=age, httponly=True, secure=SECURE, samesite="lax", path="/")


# --- Google --------------------------------------------------------------------
def start(kind, scope, user_id=None, hint=None):
    if not (CLIENT_ID and CLIENT_SECRET):
        return RedirectResponse("/#setup", 303)
    state, verifier, nonce = (secrets.token_urlsafe(32) for _ in range(3))
    c = db()
    try:
        purge(c)
        c.execute("INSERT INTO flows VALUES(?,?,?,?,?,?)", (sha(state), kind, verifier, nonce, user_id, int(time.time()) + 600))
    finally:
        c.close()
    q = {"client_id": CLIENT_ID, "redirect_uri": BASE_URL + "/auth/callback", "response_type": "code", "scope": scope,
         "state": state, "nonce": nonce, "access_type": "online", "code_challenge_method": "S256",
         "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()}
    if kind == "login":
        q["prompt"] = "select_account"
    if hint:
        q["login_hint"] = hint
    r = RedirectResponse(AUTH_URL + "?" + urlencode(q), 303)
    cookie(r, FLOW, state, 600)
    return r


@app.get("/auth/google")
def auth_google():
    return start("login", "openid email profile")


@app.get("/auth/youtube")
def auth_youtube(request: Request):
    c = db()
    try:
        u = current(request, c)
        if not u:
            return RedirectResponse("/#signin", 303)
        n = c.execute("SELECT count(*) FROM connects WHERE user_id=? AND at>?", (u["id"], int(time.time()) - DAY)).fetchone()[0]
        if n >= YT_PER_DAY:
            return RedirectResponse("/#youtube-limit", 303)
    finally:
        c.close()
    return start("youtube", YT_SCOPE, u["id"], u["email"])


def claims(id_token, nonce):
    """The token came straight from Google over HTTPS, so its contents are checked, not its signature."""
    p = id_token.split(".")[1]
    d = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    if d.get("iss") not in ("https://accounts.google.com", "accounts.google.com") or d.get("aud") != CLIENT_ID \
            or d.get("exp", 0) < time.time() or not secrets.compare_digest(str(d.get("nonce", "")), nonce) or not d.get("sub"):
        raise ValueError("bad id token")
    return d


@app.get("/auth/callback")
async def callback(request: Request, state: str = "", code: str = "", error: str = ""):
    def back(where):
        r = RedirectResponse("/#" + where, 303)
        r.delete_cookie(FLOW, path="/", secure=SECURE, httponly=True, samesite="lax")
        return r
    mine = request.cookies.get(FLOW, "")
    if not state or not mine or not secrets.compare_digest(state.encode(), mine.encode()):
        return back("signin-failed")
    c = db()
    try:
        # each sign-in attempt can be used once
        f = c.execute("DELETE FROM flows WHERE state=? AND expires>? RETURNING *", (sha(state), int(time.time()))).fetchone()
        if not f:
            return back("signin-failed")
        yt = f["kind"] == "youtube"
        if error or not code:
            return back("youtube-denied" if yt else "signin-cancelled")
        http = request.app.state.http
        try:
            t = await http.post(TOKEN_URL, data={"code": code, "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
                                                 "redirect_uri": BASE_URL + "/auth/callback", "grant_type": "authorization_code",
                                                 "code_verifier": f["verifier"]})
            t.raise_for_status()
            t = t.json()
            if not yt:
                d = claims(t["id_token"], f["nonce"])
        except (httpx.HTTPError, ValueError, KeyError, IndexError):
            return back("youtube-failed" if yt else "signin-failed")
        now = int(time.time())
        if yt:
            u = current(request, c)
            if not u or u["id"] != f["user_id"]:
                return back("signin")
            if YT_SCOPE not in t.get("scope", "").split():
                return back("youtube-denied")
            c.execute("INSERT INTO connects VALUES(?,?)", (u["id"], now))
            try:
                ch = await channels(http, t["access_token"])
            except httpx.HTTPStatusError as e:
                return back("youtube-busy" if "quota" in e.response.text.lower() else "youtube-none")
            except (httpx.HTTPError, ValueError, KeyError):
                return back("youtube-failed")
            if not ch:
                return back("youtube-none")
            c.execute("INSERT INTO youtube VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET channels=excluded.channels, fetched=excluded.fetched",
                      (u["id"], json.dumps(ch, ensure_ascii=False), now))
            return back("youtube")
        email = d.get("email") if d.get("email_verified") else None
        uid = c.execute("INSERT INTO users(sub,email,name,created) VALUES(?,?,?,?) ON CONFLICT(sub) DO UPDATE SET email=excluded.email, name=excluded.name RETURNING id",
                        (d["sub"], email, str(d.get("given_name") or d.get("name") or "")[:60], now)).fetchone()[0]
        token = secrets.token_urlsafe(32)
        c.execute("INSERT INTO sessions VALUES(?,?,?)", (sha(token), uid, now + SESSION_DAYS * DAY))
        r = back("welcome")
        cookie(r, SID, token, SESSION_DAYS * DAY)
        return r
    finally:
        c.close()


async def channels(http, token):
    """Names of followed channels, with the broad topics YouTube gives each one."""
    h, out, page = {"Authorization": "Bearer " + token}, [], None
    for _ in range(6):  # up to 300 channels
        q = {"part": "snippet", "mine": "true", "maxResults": 50, "order": "relevance"}
        if page:
            q["pageToken"] = page
        r = await http.get(YT_API + "/subscriptions", params=q, headers=h)
        r.raise_for_status()
        d = r.json()
        out += [(i["snippet"]["resourceId"]["channelId"], i["snippet"]["title"][:80]) for i in d.get("items", [])]
        page = d.get("nextPageToken")
        if not page:
            break
    topics = {}
    for k in range(0, len(out), 50):
        r = await http.get(YT_API + "/channels", headers=h,
                           params={"part": "topicDetails", "id": ",".join(i for i, _ in out[k:k + 50]), "maxResults": 50})
        r.raise_for_status()
        for i in r.json().get("items", []):
            topics[i["id"]] = [u.rsplit("/", 1)[-1][:60] for u in (i.get("topicDetails") or {}).get("topicCategories", [])][:8]
    return [{"n": n, "t": topics.get(i, [])} for i, n in out]


# --- the reader's own data -------------------------------------------------------
@app.get("/api/me")
def me(request: Request):
    c = db()
    try:
        u = current(request, c)
        if not u:
            return {"user": None, "ready": bool(CLIENT_ID and CLIENT_SECRET)}
        y = c.execute("SELECT * FROM youtube WHERE user_id=? AND fetched>?", (u["id"], int(time.time()) - YT_DAYS * DAY)).fetchone()
        return {"user": {"name": u["name"], "email": u["email"]}, "ready": True, "profile": json.loads(u["profile"]),
                "youtube": {"channels": json.loads(y["channels"]), "until": y["fetched"] + YT_DAYS * DAY} if y else None}
    finally:
        c.close()


@app.put("/api/me")
async def save(request: Request):
    body = b""
    async for part in request.stream():
        body += part
        if len(body) > MAX_PROFILE:
            raise HTTPException(413, "too_big")
    try:
        d = json.loads(body)
    except ValueError:
        raise HTTPException(400, "bad_json")
    if not isinstance(d, dict) or set(d) - {"library", "readers"}:
        raise HTTPException(400, "bad_profile")
    c = db()
    try:
        u = need(request, c)
        c.execute("UPDATE users SET profile=? WHERE id=?", (json.dumps(d, ensure_ascii=False), u["id"]))
        return {"ok": True}
    finally:
        c.close()


@app.delete("/api/youtube")
def drop_youtube(request: Request):
    c = db()
    try:
        c.execute("DELETE FROM youtube WHERE user_id=?", (need(request, c)["id"],))
        return {"ok": True}
    finally:
        c.close()


def signed_out():
    r = JSONResponse({"ok": True})
    r.delete_cookie(SID, path="/", secure=SECURE, httponly=True, samesite="lax")
    return r


@app.post("/api/signout")
def signout(request: Request):
    c = db()
    try:
        c.execute("DELETE FROM sessions WHERE token=?", (sha(request.cookies.get(SID, "")),))
        return signed_out()
    finally:
        c.close()


@app.delete("/api/me")
def erase(request: Request):
    c = db()
    try:
        c.execute("DELETE FROM users WHERE id=?", (need(request, c)["id"],))
        return signed_out()
    finally:
        c.close()


# --- pages -----------------------------------------------------------------------
@app.get("/healthz")
def healthz():
    c = db()
    try:
        c.execute("SELECT 1")
        return {"ok": True}
    finally:
        c.close()


def packed(name, kind, cache):
    """The two big files, squeezed once at start so pages load faster on phones."""
    raw = (WEB / name).read_bytes()
    small, tag = gzip.compress(raw, 9), '"' + hashlib.sha256(raw).hexdigest()[:24] + '"'

    def send(request: Request):
        h = {"Cache-Control": cache, "ETag": tag, "Vary": "Accept-Encoding"}
        if tag in request.headers.get("if-none-match", ""):
            return Response(status_code=304, headers=h)
        if "gzip" in request.headers.get("accept-encoding", ""):
            return Response(small, media_type=kind, headers={**h, "Content-Encoding": "gzip"})
        return Response(raw, media_type=kind, headers=h)
    return send


app.add_api_route("/", packed("index.html", "text/html", "no-cache"), methods=["GET", "HEAD"])
app.add_api_route("/three.min.js", packed("three.min.js", "text/javascript", "public, max-age=604800"), methods=["GET", "HEAD"])


@app.get("/google-signin.png")
def button():
    p = WEB / "google-signin.png"
    if not p.exists():
        return Response(status_code=404)
    return FileResponse(p)


@app.get("/privacy")
@app.get("/terms")
def legal(request: Request):
    t = (WEB / (request.url.path[1:] + ".html")).read_text("utf-8")
    return HTMLResponse(t.replace("{{SITE}}", html.escape(SITE_NAME)).replace("{{CONTACT}}", html.escape(CONTACT or "the site owner")))
