"""QueryFlow BI - FastAPI backend with login, roles and per-user databases.
Sections: 1 Setup | 2 Accounts & storage | 3 Data helpers | 4 Gemini + SQL safety | 5 Auto-clean | 6 Routes | 7 Run
"""
import os, re, io, time, json, hmac, uuid, hashlib, secrets, threading, webbrowser
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
import duckdb, jwt, pandas as pd, numpy as np, httpx, uvicorn
from fastapi import FastAPI, UploadFile, File, HTTPException, Depends, Header, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from urllib.parse import urlencode, quote
from pydantic import BaseModel
from sqlalchemy import create_engine, MetaData, Table, Column, Integer, String, Text, DateTime, Float, Boolean, select, insert, update, delete, func
from sqlalchemy.exc import IntegrityError
from dotenv import load_dotenv

# ---------- 1. Setup ----------
load_dotenv()
KEY, MODEL = os.getenv("GEMINI_API_KEY", ""), os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_ID", "").strip(), os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
GOOGLE_REDIRECT_URI = os.getenv("GOOGLE_REDIRECT_URI", "").strip()     # optional; auto-detected when empty
BASE = Path(__file__).parent
DATA = Path(os.getenv("DATA_DIR") or BASE / "data")
for _d in ("users", "guests", "shared"): (DATA / _d).mkdir(parents=True, exist_ok=True)
SHARED_DB = DATA / "shared" / "demo.duckdb"       # read-only demo data for viewers
app = FastAPI(title="QueryFlow BI")
ver, sug_cache, cache = {}, {}, {}                # data version per owner, suggestion cache, answer cache (MD5 keys)
BLOCKED = re.compile(r"\b(insert|update|delete|drop|alter|create|attach|detach|copy|pragma|install|load|export|call|truncate|replace|set|glob|read_\w+|\w+_scan)\b", re.I)

@app.exception_handler(Exception)        # never show raw tracebacks to users
async def _unexpected(_, e): return JSONResponse({"detail": "Unexpected server error. Please try again."}, 500)

# ---------- 2. Accounts & storage (SQLite by default, PostgreSQL if DATABASE_URL is set) ----------
def now(): return datetime.now(timezone.utc).replace(tzinfo=None)
DB_URL = (os.getenv("DATABASE_URL") or f"sqlite:///{DATA / 'app_meta.db'}").replace("postgres://", "postgresql://", 1)
engine = create_engine(DB_URL, pool_pre_ping=True, connect_args={"check_same_thread": False} if DB_URL.startswith("sqlite") else {})
md = MetaData()
users = Table("users", md, Column("id", Integer, primary_key=True, autoincrement=True), Column("email", String(255), unique=True, nullable=False),
              Column("pw_hash", String(255), nullable=False), Column("role", String(20), nullable=False), Column("created_at", DateTime))
items = Table("items", md, Column("id", Integer, primary_key=True, autoincrement=True), Column("owner", String(64), index=True),
              Column("kind", String(10)), Column("payload", Text), Column("created_at", DateTime))          # kind: pin | hist
queries = Table("queries", md, Column("id", Integer, primary_key=True, autoincrement=True), Column("owner", String(64)),
                Column("created_at", DateTime), Column("latency", Float), Column("cached", Boolean))        # usage telemetry
md.create_all(engine)

def load_secret():
    if os.getenv("SECRET_KEY"): return os.environ["SECRET_KEY"]
    f = DATA / ".secret"
    if not f.exists(): f.write_text(secrets.token_hex(32))
    return f.read_text().strip()
SECRET = load_secret()

def hash_pw(pw):                                                    # scrypt: salted, slow, stdlib only
    salt = secrets.token_bytes(16)
    return salt.hex() + "$" + hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex()
def check_pw(pw, stored):
    salt, h = stored.split("$")
    return hmac.compare_digest(hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex(), h)
def make_token(sub, hours): return jwt.encode({"sub": sub, "exp": datetime.now(timezone.utc) + timedelta(hours=hours)}, SECRET, algorithm="HS256")

class Ctx:
    """Who is calling: owner id, role, and which DuckDB file they may use."""
    def __init__(s, owner, role, email, guest, path): s.owner, s.role, s.email, s.guest, s.path = owner, role, email, guest, path
    @contextmanager
    def con(s):
        # external access off = SQL cannot read server files; viewers get a read-only connection
        c = duckdb.connect(str(s.path), read_only=(s.role == "viewer"), config={"enable_external_access": False})
        try: c.execute("SET lock_configuration=true"); yield c
        finally: c.close()
    def need_write(s):
        if s.role == "viewer": raise HTTPException(403, "Viewer accounts have read-only access.")
    def need_admin(s):
        if s.role != "admin": raise HTTPException(403, "Admin access only.")

def get_ctx(authorization: str = Header(None)) -> Ctx:
    if not authorization or not authorization.startswith("Bearer "): raise HTTPException(401, "Please log in.")
    try: sub = jwt.decode(authorization[7:], SECRET, algorithms=["HS256"])["sub"]
    except jwt.PyJWTError: raise HTTPException(401, "Session expired. Please log in again.")
    if sub.startswith("g:") and re.fullmatch(r"[0-9a-f]{32}", sub[2:]): return Ctx(sub, "analyst", None, True, DATA / "guests" / f"{sub[2:]}.duckdb")
    if not sub.startswith("u:"): raise HTTPException(401, "Please log in again.")
    with engine.begin() as c: u = c.execute(select(users).where(users.c.id == int(sub[2:]))).first()
    if not u: raise HTTPException(401, "Account not found. Please log in again.")
    return Ctx(sub, u.role, u.email, False, SHARED_DB if u.role == "viewer" else DATA / "users" / f"{u.id}.duckdb")

def save_item(owner, kind, payload):
    with engine.begin() as c:
        iid = c.execute(insert(items).values(owner=owner, kind=kind, payload=json.dumps(payload), created_at=now())).inserted_primary_key[0]
        if kind == "hist":                                           # keep the latest 50 history entries per user
            old = c.execute(select(items.c.id).where(items.c.owner == owner, items.c.kind == "hist").order_by(items.c.id.desc()).offset(50)).scalars().all()
            if old: c.execute(delete(items).where(items.c.id.in_(old)))
    return iid

def seed_admin():
    e, p = os.getenv("ADMIN_EMAIL", "").strip().lower(), os.getenv("ADMIN_PASSWORD", "")
    if not e or not p: return print("Tip: set ADMIN_EMAIL and ADMIN_PASSWORD in .env to create the admin account.")
    with engine.begin() as c:
        u = c.execute(select(users).where(users.c.email == e)).first()
        if u: c.execute(update(users).where(users.c.id == u.id).values(role="admin"))
        else: c.execute(insert(users).values(email=e, pw_hash=hash_pw(p), role="admin", created_at=now()))

def clean_guests():
    """Delete guest databases older than 24 hours."""
    for f in (DATA / "guests").glob("*.duckdb"):
        if time.time() - f.stat().st_mtime > 86400:
            with engine.begin() as c: c.execute(delete(items).where(items.c.owner == f"g:{f.stem}"))
            for x in f.parent.glob(f"{f.stem}.*"): x.unlink(missing_ok=True)

# ---------- 3. Data helpers (all take the caller's own connection) ----------
def clean_name(s):
    s = re.sub(r"\W+", "_", str(s)).strip("_").lower() or "col"
    return "t_" + s if s[0].isdigit() else s

def add_table(con, owner, name, df):
    df = df.copy(); df.columns = [clean_name(c) for c in df.columns]
    con.register("_tmp", df); con.execute(f'CREATE OR REPLACE TABLE "{name}" AS SELECT * FROM _tmp'); con.unregister("_tmp")
    ver[owner] = ver.get(owner, 0) + 1                               # new data version = old cached answers are not reused

def num(v):
    try: return None if v is None or pd.isna(v) else float(v)
    except Exception: return None

def tables(con):
    """Health profile per table using DuckDB SUMMARIZE: type, null %, min, max, mean, median, distinct."""
    out = []
    for (t,) in con.execute("SHOW TABLES").fetchall():
        rows = con.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0]
        uniq = con.execute(f'SELECT count(*) FROM (SELECT DISTINCT * FROM "{t}")').fetchone()[0]
        s = con.execute(f'SUMMARIZE "{t}"').df()
        cols = []
        for r in s.to_dict("records"):
            numeric = r["avg"] is not None and not pd.isna(r["avg"])        # mean/median only for numeric columns
            cols.append({"name": r["column_name"], "type": r["column_type"], "null_pct": round(num(r["null_percentage"]) or 0, 1),
                         "min": None if r["min"] is None else str(r["min"]), "max": None if r["max"] is None else str(r["max"]),
                         "mean": num(r["avg"]) if numeric else None, "median": num(con.execute(f'SELECT median("{r["column_name"]}") FROM "{t}"').fetchone()[0]) if numeric else None,
                         "distinct": int(r["approx_unique"])})
        out.append({"name": t, "rows": rows, "duplicates": rows - uniq, "columns": cols})
    return out

def schema_text(con):
    parts = []
    for t in tables(con):
        cols = ", ".join(f'{c["name"]} {c["type"]}' for c in t["columns"])
        sample = con.execute(f'SELECT * FROM "{t["name"]}" LIMIT 3').df().to_json(orient="records", date_format="iso")
        parts.append(f'TABLE {t["name"]} ({cols})\nSample rows: {sample}')
    return "\n\n".join(parts)

def build_demo(con, owner):
    rng, n = np.random.default_rng(42), 2000
    st = {"SP": "Sao Paulo", "RJ": "Rio de Janeiro", "MG": "Belo Horizonte", "BA": "Salvador", "RS": "Porto Alegre", "PR": "Curitiba"}
    cust = pd.DataFrame({"customer_id": range(1, 501), "state": rng.choice(list(st), 500, p=[.4, .18, .14, .1, .1, .08])}); cust["city"] = cust["state"].map(st)
    prod = pd.DataFrame({"product_id": range(1, 121), "category": rng.choice(["electronics", "furniture", "toys", "beauty", "sports", "books"], 120), "price": rng.uniform(10, 400, 120).round(2)})
    o = pd.DataFrame({"order_id": range(1, n + 1), "customer_id": rng.integers(1, 501, n), "product_id": rng.integers(1, 121, n),
        "order_date": pd.to_datetime("2025-01-01") + pd.to_timedelta(rng.integers(0, 700, n), unit="D"), "quantity": rng.integers(1, 5, n),
        "status": rng.choice(["delivered", "shipped", "canceled"], n, p=[.88, .08, .04]), "payment_type": rng.choice(["credit_card", "boleto", "voucher", "debit_card"], n, p=[.7, .2, .06, .04]),
        "review_score": rng.choice([1, 2, 3, 4, 5], n, p=[.06, .05, .12, .27, .5]).astype(float)})
    o.loc[rng.choice(n, 160, replace=False), "review_score"] = np.nan
    o = pd.concat([o, o.sample(15, random_state=1)], ignore_index=True)
    for k, v in [("customers", cust), ("products", prod), ("orders", o)]: add_table(con, owner, k, v)

def ensure_shared():
    if not SHARED_DB.exists():
        c = duckdb.connect(str(SHARED_DB)); build_demo(c, "shared"); c.close()

# ---------- 4. Gemini + SQL safety ----------
def gemini(prompt, schema):
    """Call Gemini with structured JSON output. 60s timeout, 2 tries on network errors."""
    if not KEY: raise HTTPException(400, "Gemini key missing. Add GEMINI_API_KEY to the .env file and restart.")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent?key={KEY}"
    body = {"contents": [{"parts": [{"text": prompt}]}], "generationConfig": {"responseMimeType": "application/json", "responseSchema": schema, "temperature": 0}}
    for i in range(2):
        try:
            r = httpx.post(url, json=body, timeout=60)
            if r.status_code in (429, 503) and i == 0: time.sleep(2); continue
            if r.status_code != 200: raise HTTPException(502, f"AI service error ({r.status_code}). Check your API key or try again.")
            return json.loads(r.json()["candidates"][0]["content"]["parts"][0]["text"])
        except httpx.HTTPError:
            if i == 1: raise HTTPException(504, "The AI service timed out. Please try again.")

def validate(sql):
    """Guardrail: one statement, SELECT/WITH only, no write, file-reading or admin keywords."""
    sql = sql.strip().rstrip(";").strip()
    if ";" in sql: raise ValueError("Only one statement is allowed.")
    if not re.match(r"^(select|with)\b", sql, re.I): raise ValueError("Only SELECT queries are allowed.")
    if BLOCKED.search(sql): raise ValueError("Query contains a blocked keyword.")
    return sql

S = "STRING"
SQL_SCHEMA = {"type": "OBJECT", "properties": {"sql": {"type": S}, "chart": {"type": S, "enum": ["bar", "line", "pie", "scatter", "table"]}, "x": {"type": S}, "y": {"type": S}, "title": {"type": S}}, "required": ["sql", "chart", "title"]}
LIST_SCHEMA = lambda k: {"type": "OBJECT", "properties": {k: {"type": "ARRAY", "items": {"type": S}}}, "required": [k]}

# ---------- 5. Auto-clean ----------
CURRENCY = re.compile(r"(₹|\$|€|£|rs\.?|inr|usd|,)", re.I)

def auto_clean(df):
    """Trim spaces, strip currency symbols, drop exact duplicates, standardize dates. Returns (df, log)."""
    log = []
    for c in df.select_dtypes(include=["object", "string"]).columns:
        s = df[c].astype("string").str.strip(); df[c] = s
        t = s.str.replace(CURRENCY, "", regex=True).str.replace(r"\s", "", regex=True)
        n, ok = pd.to_numeric(t, errors="coerce"), s.notna().sum()
        if ok and n.notna().sum() / ok > .9:
            df[c] = n; log.append(f"{c}: converted text to number"); continue
        try: d = pd.to_datetime(s, errors="coerce", format="mixed")
        except Exception: continue
        if ok and d.notna().sum() / ok > .9: df[c] = d.dt.normalize(); log.append(f"{c}: dates standardized (YYYY-MM-DD)")
    before = len(df); df = df.drop_duplicates()
    if before - len(df): log.append(f"Removed {before - len(df)} duplicate rows")
    return df, log or ["Data was already clean"]

# ---------- 6. Routes ----------
class Cred(BaseModel): email: str; password: str
class Ask(BaseModel):
    question: str
    prev_question: str | None = None     # follow-up context
    prev_sql: str | None = None
class Name(BaseModel): name: str
class Explain(BaseModel): sql: str; question: str = ""
class Pin(BaseModel): d: dict; st: dict
class RoleChange(BaseModel): user_id: int; role: str

@app.get("/")
def home(): return FileResponse(BASE / "static" / "index.html")

@app.get("/api/status")
def status(): return {"key_set": bool(KEY), "model": MODEL, "google": bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET)}

# --- auth ---
def session(u): return {"token": make_token(f"u:{u.id}", 168), "user": {"email": u.email, "role": u.role, "guest": False}}

@app.post("/api/auth/signup")
def signup(b: Cred):
    email = b.email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email): raise HTTPException(400, "Enter a valid email address.")
    if len(b.password) < 8: raise HTTPException(400, "Password must be at least 8 characters.")
    try:
        with engine.begin() as c: c.execute(insert(users).values(email=email, pw_hash=hash_pw(b.password), role="analyst", created_at=now()))
    except IntegrityError: raise HTTPException(400, "This email is already registered. Please log in.")
    with engine.begin() as c: return session(c.execute(select(users).where(users.c.email == email)).first())

@app.post("/api/auth/login")
def login(b: Cred):
    with engine.begin() as c: u = c.execute(select(users).where(users.c.email == b.email.strip().lower())).first()
    if not u or not check_pw(b.password, u.pw_hash): raise HTTPException(401, "Wrong email or password.")
    return session(u)

@app.post("/api/auth/guest")
def guest():
    clean_guests(); sid = uuid.uuid4().hex
    return {"token": make_token(f"g:{sid}", 24), "user": {"email": None, "role": "analyst", "guest": True}}

@app.get("/api/auth/me")
def me(ctx: Ctx = Depends(get_ctx)): return {"email": ctx.email, "role": ctx.role, "guest": ctx.guest}

# --- Google sign-in (optional: needs GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET) ---
G_AUTH, G_TOKEN, G_INFO = "https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token", "https://openidconnect.googleapis.com/v1/userinfo"

def google_redirect(request: Request):
    """Redirect URI: env value, else the Render / Hugging Face public URL, else the URL this server is running on."""
    if GOOGLE_REDIRECT_URI: return GOOGLE_REDIRECT_URI
    host = os.getenv("RENDER_EXTERNAL_URL") or (f"https://{os.getenv('SPACE_HOST')}" if os.getenv("SPACE_HOST") else str(request.base_url))
    return host.rstrip("/") + "/api/auth/google/callback"

def auth_error(msg): return RedirectResponse("/#autherr=" + quote(msg))   # the page shows this message in the login box

@app.get("/api/auth/google/login")
def google_login(request: Request):
    if not (GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET):
        return auth_error("Google sign-in is not set up yet. Add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET to the .env file and restart.")
    uri, nonce = google_redirect(request), secrets.token_urlsafe(16)
    state = jwt.encode({"p": "oauth", "n": nonce, "exp": datetime.now(timezone.utc) + timedelta(minutes=10)}, SECRET, algorithm="HS256")
    url = G_AUTH + "?" + urlencode({"client_id": GOOGLE_CLIENT_ID, "redirect_uri": uri, "response_type": "code", "scope": "openid email profile", "state": state, "prompt": "select_account"})
    r = RedirectResponse(url)
    r.set_cookie("qf_oauth", nonce, max_age=600, httponly=True, samesite="lax", secure=uri.startswith("https"))   # binds the state to this browser
    return r

@app.get("/api/auth/google/callback")
def google_callback(request: Request, code: str = None, state: str = None, error: str = None):
    if error or not code: return auth_error("Google sign-in was cancelled.")
    try: st = jwt.decode(state or "", SECRET, algorithms=["HS256"])
    except jwt.PyJWTError: return auth_error("Sign-in expired. Please try again.")
    if st.get("p") != "oauth" or not hmac.compare_digest(str(st.get("n", "")), request.cookies.get("qf_oauth", "")): return auth_error("Sign-in check failed. Please try again.")
    try:
        t = httpx.post(G_TOKEN, data={"code": code, "client_id": GOOGLE_CLIENT_ID, "client_secret": GOOGLE_CLIENT_SECRET, "redirect_uri": google_redirect(request), "grant_type": "authorization_code"}, timeout=20)
        t.raise_for_status()
        info = httpx.get(G_INFO, headers={"Authorization": "Bearer " + t.json()["access_token"]}, timeout=20).json()
    except (httpx.HTTPError, KeyError, ValueError): return auth_error("Google sign-in failed. Check the client ID, secret and redirect URI, then try again.")
    email = str(info.get("email") or "").lower()
    if not email or info.get("email_verified") not in (True, "true"): return auth_error("Your Google email is not verified.")
    is_admin = email == os.getenv("ADMIN_EMAIL", "").strip().lower()
    with engine.begin() as c:
        u = c.execute(select(users).where(users.c.email == email)).first()
        if not u:                                                    # new account: analyst (admin if it matches ADMIN_EMAIL)
            c.execute(insert(users).values(email=email, pw_hash=hash_pw(secrets.token_urlsafe(32)), role="admin" if is_admin else "analyst", created_at=now()))
            u = c.execute(select(users).where(users.c.email == email)).first()
        elif is_admin and u.role != "admin": c.execute(update(users).where(users.c.id == u.id).values(role="admin"))   # existing account is linked by email
    resp = RedirectResponse("/#gtoken=" + make_token(f"u:{u.id}", 168))     # same token as email login
    resp.delete_cookie("qf_oauth")
    return resp

# --- data (analyst/admin can write, viewer is read-only) ---
@app.get("/api/tables")
def get_tables(ctx: Ctx = Depends(get_ctx)):
    with ctx.con() as con: return tables(con)

@app.post("/api/upload")
async def upload(files: list[UploadFile] = File(...), ctx: Ctx = Depends(get_ctx)):
    ctx.need_write()
    with ctx.con() as con:
        for f in files:
            raw, ext, stem = await f.read(), Path(f.filename).suffix.lower(), Path(f.filename).stem
            if len(raw) > 25_000_000: raise HTTPException(400, f"{f.filename}: file is larger than 25 MB.")
            try:
                if ext == ".csv": add_table(con, ctx.owner, clean_name(stem), pd.read_csv(io.BytesIO(raw)))
                elif ext in (".xlsx", ".xls"):
                    sheets = pd.read_excel(io.BytesIO(raw), sheet_name=None)
                    for sh, df in sheets.items(): add_table(con, ctx.owner, clean_name(f"{stem}_{sh}" if len(sheets) > 1 else stem), df)
                else: raise HTTPException(400, f"{f.filename}: please upload CSV or Excel files.")
            except HTTPException: raise
            except Exception: raise HTTPException(400, f"{f.filename}: could not read this file. Check that it is a valid table.")
        return tables(con)

@app.post("/api/demo")
def demo(ctx: Ctx = Depends(get_ctx)):
    ctx.need_write()
    with ctx.con() as con: build_demo(con, ctx.owner); return tables(con)

@app.post("/api/reset")
def reset(ctx: Ctx = Depends(get_ctx)):
    ctx.need_write()
    with ctx.con() as con:
        for (t,) in con.execute("SHOW TABLES").fetchall(): con.execute(f'DROP TABLE "{t}"')
        ver[ctx.owner] = ver.get(ctx.owner, 0) + 1
    return []

@app.post("/api/clean")
def clean_table(b: Name, ctx: Ctx = Depends(get_ctx)):
    """One-click Auto-Clean for a table."""
    ctx.need_write()
    with ctx.con() as con:
        try: df = con.execute(f'SELECT * FROM "{b.name}"').df()
        except Exception: raise HTTPException(404, "Table not found.")
        df, log = auto_clean(df); add_table(con, ctx.owner, b.name, df)
        return {"log": log, "tables": tables(con)}

@app.post("/api/suggest")
def suggest(ctx: Ctx = Depends(get_ctx)):
    """4-5 context-aware business questions from the schema."""
    with ctx.con() as con:
        if not con.execute("SHOW TABLES").fetchall(): return {"questions": []}
        sch = schema_text(con)
    k = hashlib.md5(sch.encode()).hexdigest()
    if k not in sug_cache:
        p = f"Schema:\n{sch}\n\nWrite 5 short business questions an executive would ask: one revenue/value trend over time, one top performers, one anomaly or outlier check, one category/segment split, one cohort or share question. Use only these tables and columns."
        sug_cache[k] = gemini(p, LIST_SCHEMA("questions"))["questions"][:5]
    return {"questions": sug_cache[k]}

@app.post("/api/explain")
def explain(b: Explain, ctx: Ctx = Depends(get_ctx)):
    """Plain-English, step-by-step breakdown of a generated query."""
    sql = validate(b.sql)
    return gemini(f"Explain this DuckDB SQL for a non-technical manager in 3-6 short numbered steps, one per clause (FROM/JOIN, WHERE, GROUP BY, calculation, ORDER BY/LIMIT). Question: {b.question}\nSQL: {sql}", LIST_SCHEMA("steps"))

@app.post("/api/ask")
def ask(a: Ask, ctx: Ctx = Depends(get_ctx)):
    t0, q = time.time(), a.question.strip()
    with ctx.con() as con:
        if not con.execute("SHOW TABLES").fetchall(): raise HTTPException(400, "Upload a dataset or load the demo data first.")
        sch = schema_text(con); pc = f"{a.prev_question}|{a.prev_sql}" if a.prev_sql else ""
        ck = hashlib.md5(f"{ctx.owner}|{ver.get(ctx.owner, 0)}|{sch}|{q}|{pc}".encode()).hexdigest()
        if ck in cache: res = {**cache[ck], "cached": True, "latency": round(time.time() - t0, 3)}
        else:
            err = last = plan = df = None
            for attempts in range(1, 4):                      # self-correction loop: up to 3 tries
                p = f"You are a senior data analyst. Write ONE DuckDB SQL SELECT query.\nSchema:\n{sch}\n\nQuestion: {q}\n"
                if a.prev_sql: p += f"\nPrevious question: {a.prev_question}\nPrevious SQL: {a.prev_sql}\nIf the new question is a follow-up (filter, break down, change), modify the previous SQL. Otherwise ignore it.\n"
                if err: p += f"\nYour last query failed.\nQuery: {last}\nError: {err}\nFix it.\n"
                p += "\nRules: read-only; only the tables/columns above; readable column aliases; pick the best chart (bar/line/pie/scatter/table) and set x and y to result column names."
                plan = gemini(p, SQL_SCHEMA); last = plan["sql"]
                try: sql = validate(last); df = con.execute(f"SELECT * FROM ({sql}) LIMIT 1000").df(); break
                except Exception as e: err, df = str(e), None
            if df is None: raise HTTPException(422, "I could not build a valid query for this question. Try rephrasing it.")
            cols = list(df.columns); nums = [c for c in cols if pd.api.types.is_numeric_dtype(df[c])]
            x = plan.get("x") if plan.get("x") in cols else cols[0]
            y = plan.get("y") if plan.get("y") in cols else next((c for c in nums if c != x), None)
            chart = plan["chart"] if y and len(df) > 1 else "table"
            summ = gemini(f"Question: {q}\nResult (first 20 rows): {df.head(20).to_json(orient='records', date_format='iso')}\nTotal rows: {len(df)}.\nWrite a 2 sentence business takeaway. Use ONLY numbers shown.", {"type": "OBJECT", "properties": {"summary": {"type": S}}, "required": ["summary"]})["summary"]
            res = {"question": q, "sql": sql, "columns": cols, "rows": json.loads(df.to_json(orient="records", date_format="iso")), "chart": chart, "x": x, "y": y,
                   "title": plan["title"], "summary": summ, "attempts": attempts, "latency": round(time.time() - t0, 2), "cached": False}
            cache[ck] = res
    save_item(ctx.owner, "hist", res)                         # per-user query history
    with engine.begin() as c: c.execute(insert(queries).values(owner=ctx.owner, created_at=now(), latency=res["latency"], cached=res["cached"]))
    return res

# --- saved history and pinned dashboard (per user) ---
@app.get("/api/history")
def history(ctx: Ctx = Depends(get_ctx)):
    with engine.begin() as c: rows = c.execute(select(items).where(items.c.owner == ctx.owner, items.c.kind == "hist").order_by(items.c.id.desc()).limit(50)).all()
    return [{"id": r.id, "t": r.created_at.isoformat() + "Z", "d": json.loads(r.payload)} for r in rows]

@app.get("/api/pins")
def get_pins(ctx: Ctx = Depends(get_ctx)):
    with engine.begin() as c: rows = c.execute(select(items).where(items.c.owner == ctx.owner, items.c.kind == "pin").order_by(items.c.id)).all()
    return [{"id": r.id, **json.loads(r.payload)} for r in rows]

@app.post("/api/pins")
def add_pin(p: Pin, ctx: Ctx = Depends(get_ctx)):
    with engine.begin() as c: n = c.execute(select(func.count()).select_from(items).where(items.c.owner == ctx.owner, items.c.kind == "pin")).scalar()
    if n >= 30: raise HTTPException(400, "Dashboard is full (30 widgets). Remove one first.")
    return {"id": save_item(ctx.owner, "pin", {"d": p.d, "st": p.st})}

@app.delete("/api/pins/{pid}")
def del_pin(pid: int, ctx: Ctx = Depends(get_ctx)):
    with engine.begin() as c: c.execute(delete(items).where(items.c.id == pid, items.c.owner == ctx.owner, items.c.kind == "pin"))
    return {"ok": True}

# --- admin panel ---
@app.get("/api/admin/users")
def admin_users(ctx: Ctx = Depends(get_ctx)):
    ctx.need_admin()
    with engine.begin() as c: rows = c.execute(select(users).order_by(users.c.id)).all()
    return [{"id": r.id, "email": r.email, "role": r.role, "created": r.created_at.isoformat()} for r in rows]

@app.post("/api/admin/role")
def admin_role(b: RoleChange, ctx: Ctx = Depends(get_ctx)):
    ctx.need_admin()
    if b.role not in ("analyst", "viewer"): raise HTTPException(400, "Role must be analyst or viewer.")
    with engine.begin() as c:
        u = c.execute(select(users).where(users.c.id == b.user_id)).first()
        if not u: raise HTTPException(404, "User not found.")
        if u.role == "admin": raise HTTPException(400, "Admin roles cannot be changed here.")
        c.execute(update(users).where(users.c.id == b.user_id).values(role=b.role))
    return {"ok": True}

@app.get("/api/admin/stats")
def admin_stats(ctx: Ctx = Depends(get_ctx)):
    ctx.need_admin()
    with engine.begin() as c:
        total, nq = c.execute(select(func.count()).select_from(users)).scalar(), c.execute(select(func.count()).select_from(queries)).scalar()
    g, u = len(list((DATA / "guests").glob("*.duckdb"))), len(list((DATA / "users").glob("*.duckdb")))
    return {"users": total, "active_dbs": g + u, "queries": nq, "guests": g}

# ---------- 7. Run ----------
seed_admin(); ensure_shared()
if __name__ == "__main__":
    port = int(os.getenv("PORT", 8000))
    if not (os.getenv("RENDER") or os.getenv("PORT") or os.getenv("SPACE_ID")):   # no auto browser on cloud hosts
        threading.Timer(1.2, lambda: webbrowser.open(f"http://localhost:{port}")).start()
    uvicorn.run(app, host="0.0.0.0", port=port, proxy_headers=True, forwarded_allow_ips="*")   # proxy headers: correct https URL behind Render
