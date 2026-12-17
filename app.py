"""QueryFlow BI - FastAPI backend with login, roles and per-user databases.
Sections: 1 Setup | 2 Accounts & storage | 3 Data helpers | 4 Gemini + SQL safety | 5 Data cleaning | 6 Routes | 7 Run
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
KEY = os.getenv("GEMINI_API_KEY", "").strip()
MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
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
    """Who is calling: owner id, role, uid, and which DuckDB file they may use."""
    def __init__(s, owner, role, email, guest, path, uid=None):
        s.owner, s.role, s.email, s.guest, s.path, s.uid = owner, role, email, guest, path, uid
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
    if sub.startswith("g:") and re.fullmatch(r"[0-9a-f]{32}", sub[2:]):
        return Ctx(sub, "analyst", None, True, DATA / "guests" / f"{sub[2:]}.duckdb", uid=None)
    if not sub.startswith("u:"): raise HTTPException(401, "Please log in again.")
    uid = int(sub[2:])
    with engine.begin() as c: u = c.execute(select(users).where(users.c.id == uid)).first()
    if not u: raise HTTPException(401, "Account not found. Please log in again.")
    return Ctx(sub, u.role, u.email, False, SHARED_DB if u.role == "viewer" else DATA / "users" / f"{u.id}.duckdb", uid=u.id)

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

def parse_csv_bytes(raw: bytes) -> pd.DataFrame:
    """Read CSV bytes safely with UTF-8 first and common fallbacks if needed."""
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin1"):
        try:
            df = pd.read_csv(io.BytesIO(raw), encoding=enc)
            if df is not None and not df.empty:
                return df
        except UnicodeDecodeError:
            continue
    return pd.read_csv(io.BytesIO(raw))

def add_table(con, owner, name, df):
    if df is None or df.empty or len(df.columns) == 0:
        raise ValueError("Uploaded dataset has no rows or columns.")
    df = df.copy()
    seen = {}
    cols = []
    for raw_col in df.columns:
        base_col = clean_name(raw_col)
        cnt = seen.get(base_col, 0) + 1
        seen[base_col] = cnt
        cols.append(base_col if cnt == 1 else f"{base_col}_{cnt}")
    df.columns = cols
    con.register("_tmp", df); con.execute(f'CREATE OR REPLACE TABLE "{name}" AS SELECT * FROM _tmp'); con.unregister("_tmp")
    ver[owner] = ver.get(owner, 0) + 1                               # new data version = old cached answers are not reused

def num(v):
    try: return None if v is None or pd.isna(v) else float(v)
    except Exception: return None

def tables(con):
    """Health profile + sample preview per table using DuckDB SUMMARIZE."""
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
        preview_df = con.execute(f'SELECT * FROM "{t}" LIMIT 10').df()
        preview = json.loads(preview_df.to_json(orient="records", date_format="iso"))
        out.append({"name": t, "rows": rows, "column_count": len(cols), "duplicates": rows - uniq, "columns": cols, "preview": preview})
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
def _gemini_post(url: str, body: dict) -> dict:
    """Send a single Gemini request with bounded retries on transient 429/503/network errors."""
    delays = (1.5, 3.5, 7.0)
    last_err = "The AI service is temporarily busy. Please try again."
    with httpx.Client(timeout=65.0) as client:
        for attempt, wait in enumerate((*delays, None), start=1):
            try:
                r = client.post(url, json=body)
                if r.status_code in (429, 500, 502, 503, 504):
                    last_err = (
                        f"AI server temporarily busy ({r.status_code}). "
                        "Please try again in a few moments."
                    )
                    if wait is not None:
                        time.sleep(wait + secrets.randbelow(400) / 1000.0)
                        continue
                    raise HTTPException(503, last_err)
                if r.status_code != 200:
                    raise HTTPException(502, f"AI service error ({r.status_code}). Check your API key or model name, then try again.")
                data = r.json()
                candidates = data.get("candidates") or []
                parts = (((candidates[0] if candidates else {}).get("content") or {}).get("parts") or [])
                text = parts[0].get("text", "") if parts else ""
                if not text:
                    raise HTTPException(502, "AI returned an empty response. Please try again.")
                return json.loads(text)
            except HTTPException:
                raise
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                last_err = "Connection to the AI service timed out or was interrupted. Please try again."
                if wait is not None:
                    time.sleep(wait + secrets.randbelow(400) / 1000.0)
                    continue
                raise HTTPException(504, last_err)

def gemini(prompt, schema):
    """Call Gemini with structured JSON output and resilient retry on 503/429."""
    if not KEY:
        raise HTTPException(400, "Gemini key missing. Add GEMINI_API_KEY to the .env file and restart.")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent?key={KEY}"
    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json", "responseSchema": schema, "temperature": 0},
    }
    return _gemini_post(url, body)

def validate(sql):
    """Guardrail: one statement, SELECT/WITH only, no write, file-reading or admin keywords."""
    sql = sql.strip().rstrip(";").strip()
    if ";" in sql: raise ValueError("Only one statement is allowed.")
    if not re.match(r"^(select|with)\b", sql, re.I): raise ValueError("Only SELECT queries are allowed.")
    if BLOCKED.search(sql): raise ValueError("Query contains a blocked keyword.")
    return sql

def build_sql_prompt(sch: str, q: str, prev_question: str | None, prev_sql: str | None, recent_turns: list[dict] | None, err: str | None, last_sql: str | None) -> str:
    p = (
        "You are a senior DuckDB data analyst. Write ONE valid DuckDB SQL SELECT/WITH query that directly answers the user's question.\n"
        f"Available Schema & Sample Rows:\n{sch}\n\n"
        f"Current Question: {q}\n"
    )
    if prev_sql:
        p += (
            "\nFollow-up Context:\n"
            f"- Previous Question: {prev_question or 'N/A'}\n"
            f"- Previous SQL: {prev_sql}\n"
            "If the current question is a follow-up (such as filtering, sorting, limiting top N, breaking down by another column, or changing chart/metric), "
            "adapt or refine the previous SQL carefully. If the current question asks a completely new topic, write a fresh SQL query.\n"
        )
    if recent_turns:
        formatted = "\n".join(f"  - Q: {t.get('q','')} | SQL: {t.get('sql','')}" for t in recent_turns[-3:] if t.get("q") or t.get("sql"))
        if formatted:
            p += f"\nRecent Session Turns:\n{formatted}\n"
    if err:
        p += (
            "\nPrevious SQL Attempt Failed — Fix It:\n"
            f"- Failed SQL: {last_sql or ''}\n"
            f"- DuckDB / Validation Error: {err}\n"
            "Check exact column names, types, NULL handling, and group-by expressions in the schema above.\n"
        )
    p += (
        "\nSQL & Chart Rules:\n"
        "1. Read-only SELECT or WITH query only; never modify tables or read files.\n"
        "2. Use ONLY table and column names present in the schema above; quote identifiers if needed.\n"
        "3. Use clear, readable column aliases without spaces or special punctuation issues.\n"
        "4. Avoid division-by-zero (use NULLIF(denom, 0)) and handle NULLs cleanly.\n"
        "5. Choose the best chart from [bar, line, pie, scatter, table] and set x and y to exact output column names.\n"
    )
    return p

S = "STRING"
SQL_SCHEMA = {"type": "OBJECT", "properties": {"sql": {"type": S}, "chart": {"type": S, "enum": ["bar", "line", "pie", "scatter", "table"]}, "x": {"type": S}, "y": {"type": S}, "title": {"type": S}}, "required": ["sql", "chart", "title"]}
LIST_SCHEMA = lambda k: {"type": "OBJECT", "properties": {k: {"type": "ARRAY", "items": {"type": S}}}, "required": [k]}

# ---------- 5. Data cleaning ----------
CURRENCY = re.compile(r"(₹|\$|€|£|rs\.?|inr|usd|,)", re.I)

def clean_dataframe(df: pd.DataFrame, mode: str = "auto"):
    """Clean a DataFrame according to mode ('auto', 'trim', 'dedupe', 'drop_nulls', 'fill_zero')."""
    df = df.copy()
    log = []
    initial_rows = len(df)
    mode = (mode or "auto").strip().lower()

    if mode in ("auto", "trim"):
        for c in df.select_dtypes(include=["object", "string"]).columns:
            s = df[c].astype("string").str.strip()
            df[c] = s
        if mode == "trim":
            log.append("Trimmed extra spaces from text columns")

    if mode == "auto":
        for c in df.select_dtypes(include=["object", "string"]).columns:
            s = df[c].astype("string")
            t = s.str.replace(CURRENCY, "", regex=True).str.replace(r"\s", "", regex=True)
            n, ok = pd.to_numeric(t, errors="coerce"), s.notna().sum()
            if ok and n.notna().sum() / ok > .9:
                df[c] = n
                log.append(f"{c}: converted text/currency to number")
                continue
            try:
                d = pd.to_datetime(s, errors="coerce", format="mixed")
            except Exception:
                continue
            if ok and d.notna().sum() / ok > .9:
                df[c] = d.dt.normalize()
                log.append(f"{c}: dates standardized (YYYY-MM-DD)")

    if mode in ("auto", "dedupe"):
        before = len(df)
        df = df.drop_duplicates()
        if before - len(df):
            log.append(f"Removed {before - len(df)} duplicate rows")

    if mode == "drop_nulls":
        before = len(df)
        df = df.dropna()
        removed = before - len(df)
        log.append(f"Dropped {removed} rows with missing values" if removed else "No rows with missing values found")

    if mode == "fill_zero":
        filled_cols = 0
        for c in df.columns:
            if pd.api.types.is_numeric_dtype(df[c]):
                if df[c].isna().any():
                    df[c] = df[c].fillna(0)
                    filled_cols += 1
            elif pd.api.types.is_object_dtype(df[c]) or pd.api.types.is_string_dtype(df[c]):
                if df[c].isna().any():
                    df[c] = df[c].fillna("Unknown")
                    filled_cols += 1
        log.append(f"Filled missing values across {filled_cols} columns" if filled_cols else "No missing values to fill")

    return df, (log or ["Data was already clean"]), initial_rows, len(df)

def auto_clean(df):
    df, log, _, _ = clean_dataframe(df, "auto")
    return df, log

# ---------- 6. Routes ----------
class Cred(BaseModel): email: str; password: str
class Ask(BaseModel):
    question: str
    prev_question: str | None = None     # follow-up context
    prev_sql: str | None = None
    recent_turns: list[dict] | None = None
class Name(BaseModel):
    name: str
    mode: str = "auto"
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

@app.get("/api/preview/{table_name}")
def preview_table(table_name: str, limit: int = 25, ctx: Ctx = Depends(get_ctx)):
    safe_name = clean_name(table_name)
    safe_limit = max(1, min(int(limit), 200))
    with ctx.con() as con:
        existing = [t for (t,) in con.execute("SHOW TABLES").fetchall()]
        if safe_name not in existing:
            raise HTTPException(404, "Table not found.")
        total_rows = con.execute(f'SELECT count(*) FROM "{safe_name}"').fetchone()[0]
        df = con.execute(f'SELECT * FROM "{safe_name}" LIMIT {safe_limit}').df()
        return {
            "table": safe_name,
            "total_rows": total_rows,
            "returned_rows": len(df),
            "columns": list(df.columns),
            "rows": json.loads(df.to_json(orient="records", date_format="iso")),
        }

@app.post("/api/upload")
async def upload(files: list[UploadFile] = File(...), ctx: Ctx = Depends(get_ctx)):
    ctx.need_write()
    if not files:
        raise HTTPException(400, "Select at least one CSV or Excel file to upload.")
    loaded_names = []
    with ctx.con() as con:
        for f in files:
            raw, ext, stem = await f.read(), Path(f.filename or "").suffix.lower(), Path(f.filename or "dataset").stem
            if not raw:
                raise HTTPException(400, f"{f.filename}: file is empty.")
            if len(raw) > 25_000_000:
                raise HTTPException(400, f"{f.filename}: file is larger than 25 MB.")
            try:
                if ext == ".csv":
                    tname = clean_name(stem)
                    add_table(con, ctx.owner, tname, parse_csv_bytes(raw))
                    loaded_names.append(tname)
                elif ext in (".xlsx", ".xls"):
                    sheets = pd.read_excel(io.BytesIO(raw), sheet_name=None)
                    valid_sheets = {sh: df for sh, df in sheets.items() if df is not None and not df.empty and len(df.columns) > 0}
                    if not valid_sheets:
                        raise HTTPException(400, f"{f.filename}: no non-empty sheets found in Excel file.")
                    for sh, df in valid_sheets.items():
                        tname = clean_name(f"{stem}_{sh}" if len(sheets) > 1 else stem)
                        add_table(con, ctx.owner, tname, df)
                        loaded_names.append(tname)
                else:
                    raise HTTPException(400, f"{f.filename}: please upload CSV or Excel files.")
            except HTTPException:
                raise
            except Exception:
                raise HTTPException(400, f"{f.filename}: could not read this file. Check that it is a valid table.")
        return {"uploaded": loaded_names, "tables": tables(con)}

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
    """Clean a table using auto-clean or a selected cleaning mode."""
    ctx.need_write()
    safe_name = clean_name(b.name)
    with ctx.con() as con:
        existing = [t for (t,) in con.execute("SHOW TABLES").fetchall()]
        if safe_name not in existing:
            raise HTTPException(404, "Table not found.")
        df = con.execute(f'SELECT * FROM "{safe_name}"').df()
        cleaned_df, log, before_rows, after_rows = clean_dataframe(df, b.mode)
        add_table(con, ctx.owner, safe_name, cleaned_df)
        return {
            "table": safe_name,
            "mode": (b.mode or "auto").strip().lower(),
            "before_rows": before_rows,
            "after_rows": after_rows,
            "log": log,
            "tables": tables(con),
        }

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
    if not q:
        raise HTTPException(400, "Please enter a question.")
    with ctx.con() as con:
        if not con.execute("SHOW TABLES").fetchall():
            raise HTTPException(400, "Upload a dataset or load the demo data first.")
        sch = schema_text(con)
        pc = f"{a.prev_question or ''}|{a.prev_sql or ''}" if (a.prev_sql or a.prev_question) else ""
        ck = hashlib.md5(f"{ctx.owner}|{ver.get(ctx.owner, 0)}|{sch}|{q}|{pc}".encode()).hexdigest()
        if ck in cache:
            res = {**cache[ck], "cached": True, "latency": round(time.time() - t0, 3)}
        else:
            err = last = plan = df = None
            attempts = 0
            for attempts in range(1, 4):                      # self-correction loop: up to 3 tries
                p = build_sql_prompt(sch, q, a.prev_question, a.prev_sql, a.recent_turns, err, last)
                plan = gemini(p, SQL_SCHEMA)
                last = (plan.get("sql") or "").strip()
                try:
                    sql = validate(last)
                    df = con.execute(f"SELECT * FROM ({sql}) LIMIT 1000").df()
                    err = None
                    break
                except Exception as e:
                    err, df = str(e), None
            if df is None:
                raise HTTPException(422, f"Could not generate a valid SQL query after {attempts} attempts. Try rephrasing or simplifying your question.")
            cols = list(df.columns)
            nums = [c for c in cols if pd.api.types.is_numeric_dtype(df[c])]
            x = plan.get("x") if plan.get("x") in cols else (cols[0] if cols else None)
            y = plan.get("y") if (plan.get("y") in cols and plan.get("y") != x) else next((c for c in nums if c != x), None)
            raw_chart = plan.get("chart") or ("table" if not y or len(df) <= 1 else "bar")
            chart = raw_chart if (y and len(df) > 1) or raw_chart == "scatter" else "table"
            title = (plan.get("title") or q).strip()
            summ = gemini(
                f"Question: {q}\nResult (first 20 rows): {df.head(20).to_json(orient='records', date_format='iso')}\nTotal rows: {len(df)}.\nWrite a concise 2-sentence business takeaway. Use ONLY numbers shown in the result.",
                {"type": "OBJECT", "properties": {"summary": {"type": S}}, "required": ["summary"]},
            )["summary"]
            res = {
                "question": q,
                "sql": sql,
                "columns": cols,
                "rows": json.loads(df.to_json(orient="records", date_format="iso")),
                "chart": chart,
                "x": x,
                "y": y,
                "title": title,
                "summary": summ,
                "attempts": attempts,
                "latency": round(time.time() - t0, 2),
                "cached": False,
            }
            cache[ck] = res
    save_item(ctx.owner, "hist", res)                         # per-user query history
    with engine.begin() as c:
        c.execute(insert(queries).values(owner=ctx.owner, created_at=now(), latency=res["latency"], cached=res["cached"]))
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
    if ctx.uid is not None and b.user_id == ctx.uid:
        raise HTTPException(400, "You cannot change your own admin role.")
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
