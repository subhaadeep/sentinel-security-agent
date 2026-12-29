# Free Cloud Hosting Guide for Sentinel

Sentinel is built to deploy cleanly with **zero required API keys**, **automatic `PORT` binding**, **read-only filesystem SQLite fallback (`/tmp/sentinel.db`)**, and **cold-start auto-seeding** (`DOJO-BASELINE-VULN`, `DOJO-RETEST-FIXED`, and the initial evaluation run) so a freshly hosted instance never opens blank.

---

## Option 1 (Recommended — 1-Click, $0, No Card): Render Free Docker Blueprint

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/subhaadeep/sentinel-security-agent)

1. Click the **Deploy to Render** button above (or open `https://render.com/deploy?repo=https://github.com/subhaadeep/sentinel-security-agent`).
2. Render reads [`render.yaml`](../render.yaml) automatically and provisions:
   - Runtime: **Docker** (multi-stage Node 22 frontend builder + Python 3.12 non-root runtime)
   - Plan: **Free**
   - Health check: **`/api/health`**
   - Default env vars: `SENTINEL_HOST=0.0.0.0`, `SENTINEL_LLM_PROVIDER=auto`, `SENTINEL_CORS_ORIGINS=*`
3. *(Optional)* Supply `SENTINEL_DATABASE_URL` (e.g., Altare.gg / Neon / Supabase PostgreSQL) for persistent storage across container restarts, or `GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` for live LLM triage. Leave them blank to run offline with SQLite + the deterministic evidence-grounded baseline.
4. Click **Apply** and wait for the Docker build to finish.
5. Open your Render URL — Sentinel auto-seeds both Sentinel Dojo demo scans and the benchmark evaluation on first startup.

> **Free-tier notes:** Render free web services spin down after inactivity and have an ephemeral container filesystem. The first request after sleep wakes the container (~30–60s) and re-seeds demo scans automatically if SQLite is empty. Connect an external PostgreSQL database via `SENTINEL_DATABASE_URL` to persist custom scan history across restarts.

---

## Option 2 (Best Free Always-Warm Specs — 16 GB RAM, 2 vCPU): Hugging Face Spaces Docker Space

Hugging Face Spaces provides generous free CPU Docker hardware (**2 vCPU, 16 GB RAM**) and runs containers as **UID 1000**, matching Sentinel's non-root `sentinel` user in [`Dockerfile`](../Dockerfile).

1. Go to [huggingface.co/new-space](https://huggingface.co/new-space).
2. Choose:
   - **Space name:** e.g. `sentinel-security-agent`
   - **SDK:** **Docker** (Blank)
   - **Hardware:** **CPU basic — Free** (2 vCPU · 16 GB RAM)
3. Connect or push this repository to your Space repo.
4. Add the following YAML frontmatter at the top of the **Space's `README.md`** so Hugging Face routes traffic to port `7860`:
   ```yaml
   ---
   title: Sentinel Security Agent
   emoji: 🛡️
   colorFrom: blue
   colorTo: green
   sdk: docker
   app_port: 7860
   pinned: false
   ---
   ```
5. Under **Settings → Variables and secrets**, optionally add:
   - Variable `PORT` = `7860` (Sentinel honors `PORT` automatically when `SENTINEL_PORT` is unset)
   - Variable `SENTINEL_CORS_ORIGINS` = `*`
   - Secret `SENTINEL_DATABASE_URL` = your PostgreSQL SQLAlchemy URL *(optional)*
   - Secret `GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` *(optional)*
6. Once built, open your Space URL — `/api/health` will report `"hosted_port": 7860` and `"auto_seeded": true`.

---

## Option 3: Vercel Serverless + Altare.gg Free PostgreSQL DB

This repository includes [`vercel.json`](../vercel.json) and [`api/index.py`](../api/index.py) exporting the FastAPI ASGI `app` for serverless deployment.

1. Provision a free PostgreSQL database on **Altare.gg** (see [`ALTARE_DEPLOYMENT.md`](ALTARE_DEPLOYMENT.md)) or any free Postgres provider, and copy the SQLAlchemy connection string:
   ```
   postgresql+psycopg://sentinel_user:<PASSWORD>@<HOST>:5432/sentinel
   ```
2. Import `https://github.com/subhaadeep/sentinel-security-agent` into [vercel.com/new](https://vercel.com/new).
3. In **Project Settings → Environment Variables**, configure:
   - `SENTINEL_DATABASE_URL` = your PostgreSQL URL *(strongly recommended — serverless `/tmp` is ephemeral per invocation)*
   - `SENTINEL_CORS_ORIGINS` = `*` (or your Vercel domain)
   - `SENTINEL_LLM_PROVIDER` = `auto`
   - Optional: `GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`
4. Deploy. `api/index.py` routes both `/api/*` and the prebuilt SPA under `sentinel/app/static`.

> **Vercel Serverless Trade-Off:** Vercel Python functions have a **60s execution cap** (`maxDuration: 60` in `vercel.json`) and are stateless across cold starts, so live SSE scan streams and larger crawls work best on **Render** (Option 1), **Hugging Face Spaces** (Option 2), or **Altare.gg Docker** (Option 4). On Vercel (`VERCEL=1`), Sentinel automatically caps inline crawl budgets (`max_pages <= 8`, `max_requests <= 28`, `timeout_seconds <= 5.0`) so full Deep Scans finish cleanly inside the 60s limit.

---

## Option 4: Altare.gg Free Tier Docker Compose

For a persistent, memory-tuned full-stack deployment combining Sentinel and `postgres:16-alpine` on Altare.gg's free tier, follow the step-by-step guide in [`docs/ALTARE_DEPLOYMENT.md`](ALTARE_DEPLOYMENT.md) using [`deploy/altare/docker-compose.altare.yml`](../deploy/altare/docker-compose.altare.yml).

---

## Environment Variables Reference

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8080` | Hosting platform port (auto-honored when `SENTINEL_PORT` is unset) |
| `SENTINEL_PORT` | *(uses `PORT`)* | Explicit Sentinel port override |
| `SENTINEL_HOST` | `127.0.0.1` (`0.0.0.0` in Docker) | Bind address |
| `SENTINEL_CORS_ORIGINS` | `*` | Allowed CORS origins (comma-separated, or `*` with `allow_credentials=False`) |
| `SENTINEL_DATABASE_URL` | `sqlite:///sentinel_data/sentinel.db` (auto-fallback to `sqlite:////tmp/sentinel.db`) | SQLAlchemy URL (SQLite, PostgreSQL, MySQL) |
| `SENTINEL_LLM_PROVIDER` | `auto` | `auto`, `deterministic`, `gemini`, `openai`, `anthropic`, or `ollama` |
| `GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` | *(empty)* | Optional LLM API keys; falls back to deterministic baseline if unset |

---

## Post-Deploy Verification

```bash
# Check health, bound port, auto-seeding state, database, AI provider, and ZAP adapter
curl -s https://<your-hosted-url>/api/health | python3 -m json.tool

# Recompute an existing stored scan's scorecard against the latest rubric
curl -s -X POST https://<your-hosted-url>/api/scans/DOJO-BASELINE-VULN/rescore | python3 -m json.tool
```
