# QueryFlow BI
**Ask your data in plain English. Get a verified SQL answer, a chart and an executive report. Multi-user, with login and roles.**

LLMs guess numbers when they read raw data. QueryFlow BI never lets the LLM answer directly: Gemini only *writes SQL*, DuckDB *runs it*, so every number is real and auditable.

## Architecture
```mermaid
flowchart LR
  U[Browser: HTML/JS + Plotly] -->|JWT + question| A[FastAPI]
  A --> AU{Auth + role check}
  AU --> G[Gemini: schema-aware SQL]
  G --> V{SQL guardrail}
  V -- blocked / error --> R[Retry up to 3x with error feedback]
  R --> G
  V -- safe SELECT --> D[(Per-user DuckDB file)]
  A <--> M[(Meta DB: SQLite or PostgreSQL)]
  D --> A
  A -->|SQL, rows, takeaway| U
```
| Storage | What it holds |
|---|---|
| `data/app_meta.db` (SQLite) or `DATABASE_URL` (PostgreSQL) | users, roles, pinned widgets, query history, usage log |
| `data/users/<user_id>.duckdb` | each user's own uploaded tables (survive restarts) |
| `data/guests/<session_id>.duckdb` | demo guest data (deleted after 24 hours) |
| `data/shared/demo.duckdb` | shared read-only demo data for viewers |

## Features
| Area | What you get |
|---|---|
| Accounts | Email/password signup and login (scrypt hashed passwords, JWT token), **Continue with Google** (optional), one-click **Continue as Demo Guest** |
| Isolation | Every user only sees their own tables, pinned dashboard and query history |
| Roles | `admin`, `analyst`, `viewer` (see table below), plus an Admin panel |
| Data health | Missing %, duplicates, types, min/max/mean/median/distinct; one-click Auto-Clean |
| Smart chat | 5 suggested questions; follow-ups use the previous SQL |
| Charts | Bar, Line, Pie, Donut, Scatter, KPI cards, Table; sort, top-N, PNG download |
| Transparency | Exact SQL, plain-English Explain SQL, CSV export |
| Reports | Executive report as Markdown or PDF |
| Session | Saved query history (time, latency, cache) and pinned multi-widget dashboard |

## Roles
| Action | viewer | analyst | admin |
|---|:-:|:-:|:-:|
| Ask questions, suggestions, Explain SQL | yes | yes | yes |
| Export CSV and reports, pin charts | yes | yes | yes |
| Upload files, load demo, Auto-Clean, Clear data | no | yes | yes |
| See shared demo data | yes (only this) | own data | own data |
| Admin panel: users, change roles, usage stats | no | no | yes |

New signups are `analyst`. Guests are analysts inside their own temporary database. The admin account is created from `ADMIN_EMAIL` and `ADMIN_PASSWORD` in `.env`.

## Safety guardrails
1. One statement only, must start with `SELECT` or `WITH`.
2. Write, admin and file-reading keywords are blocked (`DROP`, `DELETE`, `INSERT`, `COPY`, `ATTACH`, `read_csv`, `glob`...).
3. DuckDB runs with **external access disabled and config locked**, so SQL cannot read files on the server.
4. Viewers open the shared DuckDB file as **read-only**.
5. Results capped at 1000 rows; uploads capped at 25 MB.
6. Roles are checked on the server for every request, not only hidden in the UI.
7. Errors shown to users are plain messages, never tracebacks.

## Run locally
```bash
pip install -r requirements.txt
cp .env.example .env     # set GEMINI_API_KEY, ADMIN_EMAIL, ADMIN_PASSWORD, SECRET_KEY
python app.py            # opens http://localhost:8000
```
Log in as the admin, or click **Continue as Demo Guest**.

## Set up "Continue with Google" (free, optional)
The button always shows. Until you add the keys it just tells the user that Google sign-in is not set up. Email login and Guest keep working.

1. Open **console.cloud.google.com** and sign in. Click the project list at the top > **New Project** > name it `QueryFlow BI` > **Create**.
2. Menu > **APIs & Services** > **OAuth consent screen** (or **Google Auth Platform** > **Branding**). Choose **External**, fill the app name, your support email and developer email, then save.
3. Open **Audience** (or **Test users**). While the app is in *Testing*, add the Gmail addresses that may sign in. To let anyone sign in, click **Publish app**. The basic email and profile scopes do not need Google review.
4. Menu > **APIs & Services** > **Credentials** > **Create credentials** > **OAuth client ID** > Application type **Web application**.
5. **Authorized JavaScript origins** (add each one you use):
   - `http://localhost:8000`
   - `https://your-app.onrender.com` (your live URL, no slash at the end)
6. **Authorized redirect URIs** (must match exactly):
   - `http://localhost:8000/api/auth/google/callback`
   - `https://your-app.onrender.com/api/auth/google/callback`
   - Hugging Face: `https://<your-name>-<space>.hf.space/api/auth/google/callback`
7. Click **Create**, then copy the **Client ID** and **Client secret** into `.env` (or your host's environment variables):
```
GOOGLE_CLIENT_ID=xxxx.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=xxxx
```
8. Restart `python app.py` and click **Continue with Google**.

Notes:
- `GOOGLE_REDIRECT_URI` is optional. If empty, the app uses `RENDER_EXTERNAL_URL` (Render), `SPACE_HOST` (Hugging Face) or the address it runs on. Set it only if your public URL is different (custom domain).
- New Google users get the `analyst` role. If their email equals `ADMIN_EMAIL`, they become `admin`.
- If the same email already has a password account, Google sign-in links to that account, so the data and dashboards stay the same.
- Only Google accounts with a verified email are accepted. The login uses a signed `state` value plus a browser cookie to block forged callbacks.
- Google changes menu names sometimes. If a name differs, look for **OAuth consent screen** or **Google Auth Platform**.

## Deploy free: get a public link

First push the project to a GitHub repo (the `.gitignore` keeps `.env` and `data/` out).

### Option A: Render (free)
1. Create a free PostgreSQL database on **neon.tech** and copy its connection string. This keeps user accounts after Render restarts.
2. On **render.com**: New > Web Service > connect your GitHub repo.
3. Settings: Runtime `Python 3`, Build command `pip install -r requirements.txt`, Start command `python app.py`, Instance type `Free`.
4. Add Environment Variables: `GEMINI_API_KEY`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `SECRET_KEY` (long random text), `DATABASE_URL` (the Neon string). For Google sign-in also add `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`.
5. Deploy. Your link looks like `https://your-app.onrender.com`.

Free Render has no permanent disk: accounts, pins and history live in Neon, but uploaded tables (DuckDB files) are cleared when the service restarts or redeploys. Add a paid disk and set `DATA_DIR` to its mount path if you need uploads to persist.

### Option B: Hugging Face Spaces (free)
1. huggingface.co > New Space > SDK **Docker** > Blank. Visibility Public.
2. Upload all project files (the `Dockerfile` is included).
3. Edit the Space's `README.md` and put this block at the very top:
```yaml
---
title: QueryFlow BI
sdk: docker
app_port: 7860
---
```
4. Space > Settings > **Variables and secrets**: add `GEMINI_API_KEY`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `SECRET_KEY` (and `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` for Google sign-in) as secrets, and `DATABASE_URL` (Neon) so accounts persist.
5. The Space builds and gives you `https://<your-name>-<space>.hf.space`.

With the free tier, files are also reset on restart. If you enable persistent storage, set `DATA_DIR=/data`.

### Cloud notes
- The app listens on `0.0.0.0` and reads the `PORT` variable; the browser auto-open is turned off on cloud hosts.
- Always set a fixed `SECRET_KEY`, otherwise logins are invalidated when files reset.

## Project layout
```
app.py              backend: auth, roles, per-user DuckDB, profiling, Gemini, guardrails, routes
static/index.html   frontend: login, UI, charts, history, pinboard, reports, admin panel
requirements.txt    dependencies
Dockerfile          for Hugging Face Spaces (or any Docker host)
.env.example        settings template
```

## Roadmap
Connect to external PostgreSQL/MySQL data sources, 30-question accuracy benchmark, password reset by email.
