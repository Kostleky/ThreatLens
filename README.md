# ThreatLens

ThreatLens is a real-time Threat Intelligence platform built with a microservices architecture.
It centralizes IP/domain investigation, live feed visibility, watchlist management, and alerting into one dashboard.

## Problem Solved

Security analysts often need to query multiple external tools manually to assess one suspicious indicator.
ThreatLens reduces this friction by exposing a single interface and two specialized backend services:
- `api1-collector`: feed ingestion and scoring
- `api2-investigator`: lookup, watchlist, and alert workflows

## Technology Stack

| Layer | Technology |
|---|---|
| Frontend | React 18 + Vite |
| API services | FastAPI (Python) |
| ML | scikit-learn / joblib model loading |
| Databases | PostgreSQL 16 (DB1 + DB2, isolated) |
| Queue | Redis 7 |
| Reverse proxy | Traefik 3 |
| Containerization | Docker + Docker Compose |
| CI/CD | Gitea Actions + Trivy + Docker Buildx |

## Architecture

```text
Frontend (React + Vite)
        |
     Traefik
     /    \
  API1    API2
   |       |
  DB1     DB2
   |
 Redis
```

Network isolation intent:
- Allowed: `frontend -> api1/api2`, `api1 -> db1/redis`, `api2 -> db2`
- Forbidden by design: `api1 -> db2`, `api2 -> db1`, `db1 <-> db2`, host direct DB access

## Repository Structure

```text
.
├── .gitea/workflows/ci.yaml
├── frontend/
├── api1-collector/
├── api2-investigator/
├── docker-compose.yml
├── .env.example
└── README.md
```

## Installation

1) Clone
```bash
git clone <your-repo-url>
cd team-07
```

2) Create `.env` from template
```bash
cp .env.example .env
```

3) Start stack
```bash
docker compose up --build
```

4) Access
- Frontend: `http://localhost:3000`
- Traefik entrypoint: `http://localhost:8080`
- Traefik dashboard: `http://localhost:8088`

## Environment Variables

| Variable | Description | Example |
|---|---|---|
| `DB1_USER` | PostgreSQL user for DB1 | `postgres` |
| `DB1_PASSWORD` | PostgreSQL password for DB1 | `postgres` |
| `DB1_NAME` | Database name for API1 | `threatlens_db1` |
| `DB2_USER` | PostgreSQL user for DB2 | `postgres` |
| `DB2_PASSWORD` | PostgreSQL password for DB2 | `postgres` |
| `DB2_NAME` | Database name for API2 | `threatlens_db2` |
| `ABUSEIPDB_API_KEY` | API key for AbuseIPDB collector | `` |
| `OTX_API_KEY` | API key for OTX collector | `` |
| `RUN_MAIN` | Enable API1 scheduler | `true` |
| `FRONTEND_PORT` | Exposed frontend port | `3000` |
| `TRAEFIK_WEB_PORT` | Exposed Traefik web port | `8080` |
| `TRAEFIK_DASHBOARD_PORT` | Exposed Traefik dashboard port | `8088` |

## API Endpoints (Current)

- API1 (`/api1`)
  - `GET /feeds/live`
  - `POST /feeds/refresh`
  - `GET /feeds/top10`
  - `GET /feeds/timeline?days=7|30`
  - `GET /feeds/stats`

- API2 (`/api2`)
  - `GET /lookup?query=<ip_or_domain>`
  - `GET /watchlist`
  - `POST /watchlist`
  - `DELETE /watchlist/{item_id}`
  - `GET /alerts`
  - `POST /alerts/check`

## Data Persistence

Named volumes are used:
- `db1-data`
- `db2-data`
- `redis-data`

Data survives container recreation and `docker compose down`.

## CI/CD

Workflow: `.gitea/workflows/ci.yaml`
- Trivy scan fails on `MEDIUM,HIGH,CRITICAL`
- Builds all service images
- Pushes images to Docker Hub

## Demo Notes

For a presentation demo:
- show `docker compose ps`
- show app pages (`/`, `/checker`, `/timeline`, `/watchlist`, `/livefeed`)
- show blocked network paths by shell checks between containers to prove isolation