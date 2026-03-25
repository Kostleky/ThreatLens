import React, { useEffect, useState } from 'react'
import { MapContainer, TileLayer, CircleMarker, Popup } from 'react-leaflet'
import 'leaflet/dist/leaflet.css'
import { fetchTop10, fetchLiveFeeds, fetchStats, fetchSources, fetchTimeline } from '../services/api'
import './Dashboard.css'

// Color palette - used to dynamically assign colors to attack types
const COLOR_PALETTE = [
  '#FF1744',   // Bright Red (ONLY RED)
  '#FF7700',   // Pure Orange
  '#FFDD00',   // Pure Yellow
  '#00CC00',   // Pure Green
  '#00CCFF',   // Bright Cyan
  '#0055FF',   // Bright Blue
  '#FF00FF',   // Magenta (distinct from red)
  '#8B4513',   // Brown
  '#CCFF33',   // Lime Green
  '#009999',   // Teal
  '#CCCCCC',   // Light Gray
  '#663399'    // Purple
]

function ScoreBar({ label, value, max = 100, color = 'var(--cyan)' }) {
  return (
    <div className="score-row">
      <span className="score-label">{label}</span>
      <div className="score-bar-track">
        <div
          className="score-bar-fill"
          style={{ width: `${(value / max) * 100}%`, background: color }}
        />
      </div>
      <span className="score-num">{value.toLocaleString()}</span>
    </div>
  )
}

export default function Dashboard() {
  const [top10, setTop10] = useState([])
  const [feeds, setFeeds] = useState([])
  const [stats, setStats] = useState({ total_threats: 0, high_severity: 0, active_sources: 0 })
  const [sources, setSources] = useState([])
  const [timeline, setTimeline] = useState({ labels: [], series: {} })
  const [error, setError] = useState(null)
  const [minScore, setMinScore] = useState(90)  // Score filter state - starts at 90

  useEffect(() => {
    Promise.all([
      fetchTop10(),
      // Load page 1 and 2 for 10000 data points total (more chance of geolocalized IPs)
      Promise.all([
        fetchLiveFeeds(1, 5000, null, 0),
        fetchLiveFeeds(2, 5000, null, 0)
      ]).then(([page1, page2]) => ({
        data: [...(page1.data || []), ...(page2.data || [])]
      })),
      fetchStats(),
      fetchSources(),
      fetchTimeline(7)
    ])
      .then(([top, liveResult, dashStats, sourcesData, timelineData]) => {
        setTop10(top)
        // Extract data array from the new pagination format
        setFeeds(liveResult && liveResult.data ? liveResult.data : [])
        setStats(dashStats)
        setSources(sourcesData)
        setTimeline(timelineData)
      })
      .catch((err) => {
        console.error('Dashboard fetch error:', err)
        setError(err.message)
      })
  }, [])

  // Calculate attack type distribution and generate colors from same data source
  const attackTypeCounts = {}
  
  // Try timeline first (has ALL types, not just the 500 fetched)
  if (timeline.series && typeof timeline.series === 'object' && !Array.isArray(timeline.series)) {
    Object.entries(timeline.series || {}).forEach(([attackType, dailyCounts]) => {
      attackTypeCounts[attackType.toLowerCase()] = 
        (Array.isArray(dailyCounts) ? dailyCounts.reduce((a, b) => a + b, 0) : 0)
    })
  }
  
  // Fallback: If timeline is empty, use the 500 fetched rows for display
  if (Object.keys(attackTypeCounts).length === 0) {
    feeds.forEach(f => {
      const aType = (f.attack_type || 'unknown').toLowerCase()
      attackTypeCounts[aType] = (attackTypeCounts[aType] || 0) + 1
    })
  }
  
  // Generate colors from SAME keys as attackTypeCounts (alphabetically sorted for determinism)
  const attackColors = {}
  const sortedTypes = Object.keys(attackTypeCounts).sort()
  sortedTypes.forEach((type, idx) => {
    attackColors[type] = COLOR_PALETTE[idx % COLOR_PALETTE.length]
  })
  
  const topAttackType = Object.entries(attackTypeCounts)
    .sort((a, b) => b[1] - a[1])[0]?.[0]
    ?.toUpperCase() || 'UNKNOWN'

  // Build map points from feeds - display ONLY IPs with real coordinates (enriched by geo-enrichment worker)
  const mapPoints = feeds
    .filter(f => f.has_real_coordinates && f.score >= minScore)
    .map(f => ({
      ip: f.ip,
      lat: f.latitude,
      lng: f.longitude,
      score: f.score,
      attack_type: f.attack_type
    }))

  const topThreatRows = top10.length > 0 ? top10 : feeds.slice(0, 5)

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <div className="breadcrumb">
          THREATLENS <span>/</span> DASHBOARD
        </div>
        <h1>THREAT <span>OVERVIEW</span></h1>
        <p>REAL-TIME GLOBAL THREAT INTELLIGENCE DASHBOARD — AUTO-REFRESH 60s</p>
      </div>

      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-label">Total Threats Today</div>
          <div className="stat-value red">{stats.total_threats.toLocaleString()}</div>
          <div className="stat-sub">Database count</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Top Attack Type</div>
          <div className="stat-value cyan" style={{ fontSize: '18px', paddingTop: '4px' }}>
            {topAttackType}
          </div>
          <div className="stat-sub">Most common</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Active Sources</div>
          <div className="stat-value amber">{stats.active_sources}</div>
          <div className="stat-sub">{sources.map(s => s.name).join(' + ') || 'Loading...'}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">High Severity (≥90)</div>
          <div className="stat-value red">{stats.high_severity}</div>
          <div className="stat-sub">Immediate action required</div>
        </div>
      </div>
      {error && (
        <div className="card card-red" style={{ marginBottom: 16, padding: 12 }}>
          Backend error: {error}
        </div>
      )}

      {/* Score Filter for Map */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
          <label style={{ whiteSpace: 'nowrap', fontWeight: 600 }}>MIN SCORE:</label>
          <input
            type="range"
            min="0"
            max="100"
            step="10"
            value={minScore}
            onChange={(e) => setMinScore(Number(e.target.value))}
            style={{ flex: 1, cursor: 'pointer' }}
          />
          <span style={{ minWidth: 40, textAlign: 'right', fontWeight: 600, color: 'var(--cyan)' }}>
            {minScore}
          </span>
        </div>
      </div>

      <div className="dashboard-grid">
        {/* World Map */}
        <div className="card map-card">
          <div className="card-title">
            <div className="dot-live" style={{ width: 6, height: 6 }} />
            LIVE THREAT MAP
            <span className="card-sub">ORIGIN DISTRIBUTION</span>
          </div>
          <div className="map-wrap">
            <MapContainer
              center={[20, 0]}
              zoom={2}
              style={{ height: '100%', width: '100%' }}
              zoomControl={true}
              dragging={true}
              scrollWheelZoom={true}
              doubleClickZoom={true}
              touchZoom={true}
              attributionControl={false}
            >
              <TileLayer url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png" />
              {mapPoints.map((pt, i) => (
                <React.Fragment key={i}>
                  <CircleMarker
                    center={[pt.lat, pt.lng]}
                    radius={Math.max(3, Math.log(pt.score + 1) * 2)}
                    pathOptions={{
                      color: attackColors[pt.attack_type?.toLowerCase()] || COLOR_PALETTE[0],
                      fillColor: attackColors[pt.attack_type?.toLowerCase()] || COLOR_PALETTE[0],
                      fillOpacity: 0.4,
                      weight: 1,
                    }}
                  >
                    <Popup>
                      <div style={{ minWidth: 140 }}>
                        <div style={{ color: 'var(--cyan)', fontWeight: 600, marginBottom: 4 }}>{pt.ip}</div>
                        <div style={{ color: 'var(--text-secondary)', fontSize: 11 }}>Type: {pt.attack_type}</div>
                        <div style={{ color: 'var(--text-secondary)', fontSize: 11 }}>Score: {pt.score.toFixed(0)}%</div>
                      </div>
                    </Popup>
                  </CircleMarker>
                </React.Fragment>
              ))}
            </MapContainer>
            {mapPoints.length === 0 && (
              <div style={{ position: 'absolute', inset: 0, display: 'grid', placeItems: 'center', color: 'var(--text-dim)', fontSize: 12 }}>
                No geolocation data available yet (waiting for CSV download)
              </div>
            )}
          </div>
          <div className="map-legend">
            {Object.entries(attackColors).slice(0, 6).map(([type, color]) => (
              <div key={type} className="legend-item">
                <span className="legend-dot" style={{ background: color }} />
                <span>{type.toUpperCase()}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Right panel */}
        <div className="right-panel">
          {/* Attack distribution */}
          <div className="card panel-card">
            <div className="card-title">ATTACK DISTRIBUTION</div>
            <div className="dist-list">
              {Object.entries(attackTypeCounts)
                .sort((a, b) => b[1] - a[1])
                .map(([type, count]) => (
                  <ScoreBar
                    key={type}
                    label={type.toUpperCase()}
                    value={count}
                    max={Math.max(...Object.values(attackTypeCounts), 1)}
                    color={attackColors[type] || '#FF1744'}
                  />
                ))}
            </div>
          </div>

          {/* Top threats */}
          <div className="card panel-card">
            <div className="card-title">
              TOP THREATS
              <span className="card-sub">HIGHEST SCORES</span>
            </div>
            <div className="top-threats">
              {topThreatRows.slice(0, 5).map((f, i) => (
                <div key={i} className="threat-row">
                  <span className="threat-rank">#{i + 1}</span>
                  <span className="threat-ip">{f.ip}</span>
                  <span className="tag tag-red" style={{ fontSize: 9 }}>{f.country}</span>
                  <span
                    className="threat-score"
                    style={{ color: f.score >= 90 ? 'var(--red)' : f.score >= 70 ? 'var(--amber)' : 'var(--cyan)' }}
                  >{f.score.toFixed(0)}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Recent feed table */}
      <div className="card mt-16">
        <div className="card-title" style={{ padding: '16px 20px' }}>
          RECENT THREAT FEED
          <span className="card-sub">LATEST ENTRIES FROM COLLECTORS</span>
        </div>
        <table className="threat-table">
          <thead>
            <tr>
              <th>IP ADDRESS</th>
              <th>COUNTRY</th>
              <th>ATTACK TYPE</th>
              <th>SCORE</th>
              <th>LAST SEEN</th>
            </tr>
          </thead>
          <tbody>
            {feeds.slice(0, 10).map((f, i) => (
              <tr key={i}>
                <td className="ip-cell">{f.ip}</td>
                <td><span className="tag tag-cyan">{f.country}</span></td>
                <td><span style={{ color: attackColors[f.attack_type?.toLowerCase()] || '#FF1744' }}>{f.attack_type?.toUpperCase()}</span></td>
                <td>
                  <span style={{
                    color: f.score >= 90 ? 'var(--red)' : f.score >= 70 ? 'var(--amber)' : 'var(--cyan)',
                    fontWeight: 600,
                  }}>
                    {f.score.toFixed(0)}%
                  </span>
                </td>
                <td style={{ color: 'var(--text-dim)', fontSize: 12 }}>{f.last_seen ? new Date(f.last_seen).toLocaleDateString() : 'N/A'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
