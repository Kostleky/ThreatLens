import React, { useEffect, useState, useRef } from 'react'
import { fetchLiveFeeds, refreshFeeds } from '../services/api'
import './LiveFeed.css'

const SCORE_COLOR = (s) =>
  s >= 90 ? 'var(--red)' : s >= 70 ? 'var(--amber)' : s >= 40 ? 'var(--cyan)' : 'var(--green)'

// Display names for UI (what user sees)
const ATTACK_TYPES = ['All', 'SSH Brute Force', 'HTTP Flood', 'Malware C2', 'Port Scan', 'Web Scraping']

// Map display names to backend enum values
const ATTACK_TYPE_ENUM_MAP = {
  'SSH Brute Force': 'ssh_attack',
  'HTTP Flood': 'ddos',
  'Malware C2': 'c2',
  'Port Scan': 'scanner',
  'Web Scraping': 'botnet'
}

function FlashRow({ entry, isNew }) {
  return (
    <tr className={isNew ? 'row-flash' : ''}>
      <td>
        <div className="live-indicator">
          <span className="mini-dot" />
          <span className="ip-cell">{entry.ip}</span>
        </div>
      </td>
      <td><span className="tag tag-cyan" style={{ fontSize: 9 }}>{entry.country}</span></td>
      <td style={{ color: 'var(--text-secondary)' }}>{entry.attack_type}</td>
      <td>
        <span style={{ color: SCORE_COLOR(entry.score), fontWeight: 700, fontSize: 13 }}>
          {entry.score}
        </span>
      </td>
      <td>{entry.reports.toLocaleString()}</td>
      <td style={{ color: 'var(--text-dim)', fontSize: 10 }}>{entry.last_seen}</td>
      <td>
        <span className={`tag ${entry.score >= 90 ? 'tag-red' : entry.score >= 70 ? 'tag-amber' : 'tag-cyan'}`}
          style={{ fontSize: 8 }}>
          {entry.score >= 90 ? 'CRITICAL' : entry.score >= 70 ? 'HIGH' : 'MEDIUM'}
        </span>
      </td>
    </tr>
  )
}

export default function LiveFeed() {
  const [feeds, setFeeds] = useState([])
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState(null)
  
  // Pagination & filtering
  const [page, setPage] = useState(1)
  const [ipSearch, setIpSearch] = useState('')
  const [filterType, setFilterType] = useState('All')
  const [minScore, setMinScore] = useState(0)
  const [limit] = useState(50)
  const [pagination, setPagination] = useState({ page: 1, limit: 50, total: 0, total_pages: 0 })
  
  // Auto-refresh
  const [countdown, setCountdown] = useState(60)
  const countdownRef = useRef(null)
  const autoRefreshRef = useRef(null)

  const load = async (isAuto = false) => {
    if (!isAuto) setLoading(true)
    try {
      // Convert display name to backend enum value
      const attackTypeParam = filterType !== 'All' ? ATTACK_TYPE_ENUM_MAP[filterType] : null
      const result = await fetchLiveFeeds(page, limit, attackTypeParam, minScore, ipSearch || null)
      setError(null)
      
      if (result && result.data) {
        setFeeds(result.data)
        setPagination(result.pagination || { page: 1, limit: 50, total: 0, total_pages: 0 })
      } else {
        setFeeds([])
        setPagination({ page: 1, limit: 50, total: 0, total_pages: 0 })
      }
    } catch (err) {
      setError(err.message)
      setFeeds([])
    } finally {
      setLoading(false)
    }
  }

  const handleManualRefresh = async () => {
    setRefreshing(true)
    setCountdown(60)
    try { await refreshFeeds() } catch {}
    setPage(1)  // Reset to page 1 after refresh
    setRefreshing(false)
  }

  // Reload when filters/search changes
  useEffect(() => {
    setPage(1)  // Reset to page 1
  }, [filterType, minScore, ipSearch])

  // Load data when page or filters change
  useEffect(() => {
    load()
  }, [page, filterType, minScore, ipSearch])

  // Auto-refresh every 60s
  useEffect(() => {
    autoRefreshRef.current = setInterval(() => {
      load()
      setCountdown(60)
    }, 60000)

    countdownRef.current = setInterval(() => {
      setCountdown(prev => (prev <= 1 ? 60 : prev - 1))
    }, 1000)

    return () => {
      clearInterval(autoRefreshRef.current)
      clearInterval(countdownRef.current)
    }
  }, [])

  const stats = {
    critical: feeds.filter(f => f.score >= 90).length,
    high: feeds.filter(f => f.score >= 70 && f.score < 90).length,
    medium: feeds.filter(f => f.score >= 40 && f.score < 70).length,
    low: feeds.filter(f => f.score < 40).length,
  }

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <div className="breadcrumb">THREATLENS <span>/</span> LIVE FEED</div>
        <h1>REAL-TIME <span>THREAT FEED</span></h1>
        <p>AUTO-REFRESH EVERY 60 SECONDS — SOURCED FROM ABUSEIPDB + OTX ALIENTVAULT</p>
      </div>
      {error && (
        <div className="card card-red" style={{ marginBottom: 16, padding: 12 }}>
          Backend error: {error}
        </div>
      )}

      {/* Controls bar */}
      <div className="feed-controls card">
        <div className="controls-left">
          <div className="dot-live" style={{ width: 8, height: 8 }} />
          <span className="live-text">LIVE</span>
          <span className="feed-count">{feeds.length} entries</span>
          <span className="total-loaded">/ {pagination.total} total</span>
        </div>

        <div className="controls-center">
          <span className="filter-label">TYPE:</span>
          <div className="filter-chips">
            {ATTACK_TYPES.map(t => (
              <button
                key={t}
                className={`filter-chip ${filterType === t ? 'active' : ''}`}
                onClick={() => setFilterType(t)}
              >
                {t === 'All' ? 'ALL' : t}
              </button>
            ))}
          </div>
        </div>

        <div className="controls-right">
          <span className="filter-label">MIN SCORE:</span>
          <input
            type="range" min="0" max="100" step="10"
            value={minScore}
            onChange={e => setMinScore(Number(e.target.value))}
            className="score-range"
          />
          <span className="range-val">{minScore}</span>

          <button
            className={`btn ${refreshing ? 'refreshing' : ''}`}
            onClick={handleManualRefresh}
            disabled={refreshing}
          >
            {refreshing ? 'REFRESHING...' : `REFRESH (${countdown}s)`}
          </button>
        </div>
      </div>

      {/* Search bar */}
      <div className="card" style={{ marginBottom: 16, padding: 12, display: 'flex', gap: 12, alignItems: 'center' }}>
        <span style={{ color: 'var(--text-secondary)', fontSize: 12 }}>IP SEARCH:</span>
        <input
          type="text"
          placeholder="Search by IP (e.g., 192.168)"
          value={ipSearch}
          onChange={e => setIpSearch(e.target.value)}
          style={{
            flex: 1,
            padding: '8px 12px',
            background: 'var(--bg-secondary)',
            border: '1px solid var(--border)',
            color: 'var(--text-primary)',
            fontFamily: 'JetBrains Mono',
            fontSize: 12,
            borderRadius: 4
          }}
        />
        {ipSearch && (
          <button onClick={() => setIpSearch('')} style={{ padding: '4px 8px', fontSize: 12 }}>
            CLEAR
          </button>
        )}
      </div>

      {/* Stats strip */}
      <div className="feed-stats">
        {[
          { label: 'Critical (≥90)', value: stats.critical, color: 'var(--red)' },
          { label: 'High (70-89)', value: stats.high, color: 'var(--amber)' },
          { label: 'Medium (40-69)', value: stats.medium, color: 'var(--cyan)' },
          { label: 'Low (<40)', value: stats.low, color: 'var(--green)' },
        ].map(s => (
          <div key={s.label} className="feed-stat-pill">
            <span className="pill-dot" style={{ background: s.color }} />
            <span className="pill-label">{s.label}</span>
            <span className="pill-val" style={{ color: s.color }}>{s.value}</span>
          </div>
        ))}
      </div>

      {/* Table */}
      <div className="card feed-table-card">
        {loading ? (
          <div className="feed-loading">
            <div className="loading-bar">
              <span/><span/><span/><span/><span/>
            </div>
            <span>SYNCING THREAT FEEDS...</span>
          </div>
        ) : (
          <table className="threat-table feed-table">
            <thead>
              <tr>
                <th>IP ADDRESS</th>
                <th>COUNTRY</th>
                <th>ATTACK TYPE</th>
                <th>SCORE</th>
                <th>REPORTS</th>
                <th>LAST SEEN</th>
                <th>SEVERITY</th>
              </tr>
            </thead>
            <tbody>
              {feeds.length === 0 ? (
                <tr>
                  <td colSpan="7" style={{ textAlign: 'center', padding: 40, color: 'var(--text-dim)' }}>
                    No entries match current filters
                  </td>
                </tr>
              ) : (
                feeds.map((entry, i) => (
                  <FlashRow key={`${entry.ip}-${i}`} entry={entry} isNew={false} />
                ))
              )}
            </tbody>
          </table>
        )}
      </div>

      {/* Pagination */}
      <div className="card" style={{ marginTop: 16, padding: 12, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span style={{ color: 'var(--text-secondary)', fontSize: 12 }}>
          Page {pagination.page} of {Math.max(1, pagination.total_pages)} | Showing {feeds.length} of {pagination.total} total
        </span>
        <div style={{ display: 'flex', gap: 8 }}>
          <button
            onClick={() => setPage(p => Math.max(1, p - 1))}
            disabled={page === 1 || loading}
            style={{ padding: '6px 12px', fontSize: 11 }}
          >
            ← PREV
          </button>
          <button
            onClick={() => setPage(p => Math.min(pagination.total_pages, p + 1))}
            disabled={page >= pagination.total_pages || loading}
            style={{ padding: '6px 12px', fontSize: 11 }}
          >
            NEXT →
          </button>
        </div>
      </div>

      <div className="feed-footer">
        <span>Next auto-refresh in <strong style={{ color: 'var(--cyan)' }}>{countdown}s</strong></span>
      </div>
    </div>
  )
}
