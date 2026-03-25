# ThreatLens — Frontend (Member 1)

React 18 + Vite SOC dashboard interface for the ThreatLens threat intelligence platform.

## Pages

| Route | Page | APIs Used |
|-------|------|-----------|
| `/` | Dashboard | `GET /api1/feeds/top10`, `GET /api1/feeds/live` |
| `/checker` | IP Checker | `GET /api2/lookup?query={ip_or_domain}` |
| `/timeline` | Timeline | `GET /api1/feeds/timeline?days=7\|30` |
| `/watchlist` | Watchlist | `GET/POST/DELETE /api2/watchlist`, `GET /api2/alerts` |
| `/livefeed` | Live Feed | `GET /api1/feeds/live`, `POST /api1/feeds/refresh` |

## Tech Stack

- React 18 + Vite 5
- React Router v6
- Axios (API calls)
- Recharts (Timeline area chart)
- React-Leaflet + Leaflet (world map)
- JetBrains Mono + Rajdhani (fonts)

## Local Dev

```bash
cd frontend
npm install
npm run dev       # http://localhost:3000
```

**Note:** Vite proxies `/api1` → `http://api1:8001` and `/api2` → `http://api2:8002`.  
When running standalone (without Docker), update `vite.config.js` proxy targets to your local API URLs.

## Docker

```bash
# Development (hot reload)
docker build --target development -t threatlens-frontend .
docker run -p 3000:3000 -v $(pwd)/src:/app/src threatlens-frontend

# Production build
docker build --target production -t threatlens-frontend .
docker run -p 3000:3000 threatlens-frontend
```

## Environment Variables

Frontend proxy targets are read from environment variables in containerized mode:
- `API1_TARGET`
- `API2_TARGET`
- `PORT`

## File Structure

```
frontend/
├── src/
│   ├── components/
│   │   ├── Sidebar.jsx        # Navigation sidebar
│   │   └── Sidebar.css
│   ├── pages/
│   │   ├── Dashboard.jsx      # World map + stats
│   │   ├── IPChecker.jsx      # IP/domain lookup
│   │   ├── Timeline.jsx       # Attack trend chart
│   │   ├── Watchlist.jsx      # Monitor + alerts
│   │   └── LiveFeed.jsx       # Auto-refresh feed
│   ├── services/
│   │   └── api.js             # Axios API layer (real APIs only)
│   ├── App.jsx                # Router + layout
│   ├── App.css
│   ├── index.css              # Global theme (terminal aesthetic)
│   └── main.jsx
├── index.html
├── vite.config.js
├── Dockerfile                 # Multi-stage: dev + production
└── .dockerignore
```

## API Integration Notes

The frontend uses real backend responses only.
If an API fails, pages display explicit error states instead of simulated fallback data.
