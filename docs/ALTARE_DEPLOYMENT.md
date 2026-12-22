# Deploying Sentinel + PostgreSQL on Altare.gg (Free Tier)

Sentinel ships with zero-config **SQLite** for instant local evaluation AND full **SQLAlchemy 2.0 PostgreSQL/MySQL** support so you can run persistent cloud storage on **Altare.gg's Free Tier** (`https://altare.gg/en/pricing` — ~4–6 GB RAM, 1.25–1.5 vCPU, 10–15 GB disk across free container/Linux instances).

## Option A: Single-Container Altare App + Managed / Sidecar PostgreSQL (`docker-compose`)

1. Provision a free Linux / Docker instance in `console.altare.gg`.
2. Clone your Sentinel GitHub repository inside the instance:
   ```bash
   git clone https://github.com/subhaadeep/sentinel-security-agent.git
   cd sentinel-security-agent
   ```
3. Configure your environment secrets from the template:
   ```bash
   cp deploy/altare/altare.env.example deploy/altare/.env
   # Edit deploy/altare/.env and set a strong ALTARE_DB_PASSWORD (and optional GEMINI_API_KEY)
   ```
4. Launch the memory-tuned stack (`postgres:16-alpine` capped at 512 MB + Sentinel capped at 768 MB):
   ```bash
   docker compose -f deploy/altare/docker-compose.altare.yml --env-file deploy/altare/.env up -d --build
   ```
5. Open `http://<your-altare-host>:8080` and verify **Storage: `postgresql+psycopg`** in the sidebar telemetry panel!

## Option B: Connect Local Sentinel to a Remote Altare PostgreSQL Database

If you run Sentinel locally on your laptop and want scan history stored in a PostgreSQL database hosted on your Altare free-tier instance:

1. Create a PostgreSQL database (`sentinel`) and user (`sentinel_user`) on your Altare instance.
2. Open Sentinel locally -> navigate to **Settings & DB** -> paste your connection string into **Test Remote / Altare.gg SQLAlchemy Connection String**:
   ```
   postgresql+psycopg://sentinel_user:<PASSWORD>@<YOUR_ALTARE_HOST>:5432/sentinel
   ```
3. Click **Test Connection** (or run `sentinel db-check --url "postgresql+psycopg://..."` from the CLI).
4. Once verified, save it in your local `.env` as `SENTINEL_DATABASE_URL=...` and restart `sentinel serve` — Sentinel automatically initializes all tables (`scans`, `finding_reviews`, `evaluation_runs`) via SQLAlchemy!

## Option C: Direct Python Runtime in an Altare Linux Sandbox (No Docker)

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt && pip install -e . --no-deps
chmod +x deploy/altare/start-altare.sh
./deploy/altare/start-altare.sh
```
