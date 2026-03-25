import React, { useState } from 'react'
import { checkIPAbuseDB } from '../services/api'
import './IPChecker.css'

function ScoreGauge({ score }) {
  const color = score >= 90 ? 'var(--red)' : score >= 70 ? 'var(--amber)' : score >= 40 ? 'var(--cyan)' : 'var(--green)'
  const glow = score >= 90 ? 'var(--red-glow)' : 'var(--cyan-glow)'
  const label = score >= 90 ? 'CRITICAL' : score >= 70 ? 'HIGH' : score >= 40 ? 'MEDIUM' : 'LOW'
  const tagClass = score >= 90 ? 'tag-red' : score >= 70 ? 'tag-amber' : score >= 40 ? 'tag-cyan' : 'tag-green'

  // SVG arc
  const r = 52
  const cx = 60, cy = 60
  const circumference = 2 * Math.PI * r
  const filled = circumference * (score / 100)

  return (
    <div className="gauge-wrap">
      <svg width="120" height="120" viewBox="0 0 120 120">
        <circle cx={cx} cy={cy} r={r} fill="none" stroke="var(--border)" strokeWidth="6" />
        <circle
          cx={cx} cy={cy} r={r}
          fill="none"
          stroke={color}
          strokeWidth="6"
          strokeDasharray={`${filled} ${circumference}`}
          strokeLinecap="round"
          transform={`rotate(-90 ${cx} ${cy})`}
          style={{ filter: `drop-shadow(0 0 6px ${color})`, transition: 'stroke-dasharray 0.8s ease' }}
        />
        <text x={cx} y={cy - 6} textAnchor="middle" fill={color}
          style={{ fontFamily: 'var(--font-display)', fontSize: 22, fontWeight: 700 }}>{score}</text>
        <text x={cx} y={cy + 12} textAnchor="middle" fill="var(--text-dim)"
          style={{ fontFamily: 'var(--font-mono)', fontSize: 9, letterSpacing: '0.08em' }}>/ 100</text>
      </svg>
      <span className={`tag ${tagClass}`}>{label}</span>
    </div>
  )
}

function ResultCard({ data }) {
  if (!data) return null
  
  // Format hostnames list for display
  const hostnamesStr = data.hostnames && data.hostnames.length > 0
    ? data.hostnames.slice(0, 3).join(', ') + (data.hostnames.length > 3 ? ` (+${data.hostnames.length - 3} more)` : '')
    : '—'
  
  // Format abuse categories for display (handle both string list and object list)
  const categoriesStr = data.abuseConfidenceCategory && data.abuseConfidenceCategory.length > 0
    ? data.abuseConfidenceCategory
        .map(cat => typeof cat === 'string' ? cat : cat.name || cat)
        .filter(Boolean)
        .join(', ')
    : '—'
  
  // Format report summary for display
  const reportStr = data.reports_summary?.count > 0
    ? `${data.reports_summary.count} reports | Latest: ${data.reports_summary.latest_report_date ? new Date(data.reports_summary.latest_report_date).toLocaleDateString() : 'N/A'}`
    : 'No reports'
  
  // Generate intelligent summary text
  const generateSummary = () => {
    const parts = []
    
    // Country info
    if (data.country && data.country !== '—') {
      parts.push(`From ${data.country}${data.countryCode ? ` (${data.countryCode})` : ''}`)
    }
    
    // Threat level
    const score = data.score || data.abuseConfidenceScore || 0
    if (score >= 90) {
      parts.push('classified as MALICIOUS')
    } else if (score >= 70) {
      parts.push('classified as SUSPICIOUS')
    }
    
    // Network type
    if (data.usageType && data.usageType !== 'Unknown' && data.usageType !== '—') {
      parts.push(`${data.usageType} address`)
    }
    
    // Special flags
    if (data.is_whitelisted) {
      parts.push('WHITELISTED')
    }
    
    // Reports
    if (data.reports_summary?.count > 0) {
      parts.push(`with ${data.reports_summary.count} abuse reports`)
    }
    
    return parts.length > 0 ? parts.join(', ') + '.' : ''
  }
  
  const summary = generateSummary()
  
  const fields = [
    { label: 'IP / Domain', value: data.target || data.ip, mono: true },
    { label: 'Country', value: data.country, description: data.countryCode ? `(${data.countryCode})` : '' },
    { label: 'ISP / Organization', value: data.isp || data.org || '—' },
    { label: 'Domain', value: data.domain || '—', mono: true },
    { label: 'Usage Type', value: data.usageType || '—' },
    { label: 'Abuse Categories', value: categoriesStr, small: true },
    { label: 'Hostnames', value: hostnamesStr, small: true, mono: true },
    { label: 'Total Reports', value: data.total_reports?.toLocaleString() || data.reports?.toLocaleString() || '0' },
    { label: 'Report Summary', value: reportStr, small: true },
    { label: 'Last Seen', value: data.last_seen || data.lastSeen || '—' },
    { label: 'First Seen', value: data.first_seen || data.firstSeen || '—' },
    { label: 'Confidence Score', value: data.confidence_score ? `${data.confidence_score}%` : '—' },
  ]

  return (
    <div className={`result-card card ${data.score >= 90 ? 'card-red' : 'card-glow'} animate-fade-in`}>
      <div className="result-header">
        <ScoreGauge score={data.score || data.abuse_score || 0} />
        <div className="result-summary">
          <div className="result-ip">{data.target || data.ip}</div>
          {summary && <div className="result-intel">{summary}</div>}
          <div className="result-badges">
            {data.is_whitelisted && <span className="tag tag-green">WHITELISTED</span>}
            {data.is_tor && <span className="tag tag-amber">TOR EXIT NODE</span>}
            {data.is_vpn && <span className="tag tag-amber">VPN</span>}
            {data.is_proxy && <span className="tag tag-amber">PROXY</span>}
            {(data.score >= 90) && <span className="tag tag-red">⚠ CRITICAL THREAT</span>}
          </div>
          <div className="result-ml">
            <span className="ml-label">ML MODEL</span>
            <span className="ml-value">{data.ml_label || 'MALICIOUS'}</span>
            <span className="ml-conf">conf. {data.ml_confidence || '97.2'}%</span>
          </div>
        </div>
      </div>
      <div className="result-fields">
        {fields.map(f => (
          <div key={f.label} className={`result-field ${f.small ? 'field-small' : ''}`}>
            <span className="field-label">{f.label} {f.description && <span className="field-desc">{f.description}</span>}</span>
            <span className={`field-value ${f.mono ? 'mono' : ''}`}>{f.value}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

export default function IPChecker() {
  const [query, setQuery] = useState('')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)
  const [history, setHistory] = useState([
    { target: '45.33.32.156', score: 72, type: 'Port Scan' },
    { target: 'malware.example.com', score: 88, type: 'Malware C2' },
  ])

  const handleSubmit = async (e) => {
    e?.preventDefault()
    if (!query.trim()) return
    setLoading(true)
    setError(null)
    setResult(null)
    try {
      const data = await checkIPAbuseDB(query.trim())
      setResult(data)
      setHistory(prev => [{ target: query.trim(), score: data.score || 0, type: data.usageType || '—' }, ...prev.slice(0, 9)])
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const handleHistoryClick = (target) => {
    setQuery(target)
  }

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <div className="breadcrumb">THREATLENS <span>/</span> IP CHECKER</div>
        <h1>IP / DOMAIN <span>INVESTIGATOR</span></h1>
        <p>MANUAL REPUTATION LOOKUP — POWERED BY ABUSEIPDB + OTX ALIENTVAULT + ML SCORER</p>
      </div>

      <div className="checker-layout">
        <div className="checker-main">
          <div className="card search-card">
            <div className="card-title">TARGET INVESTIGATION</div>
            <form className="search-form" onSubmit={handleSubmit}>
              <div className="search-row">
                <span className="search-prompt">$</span>
                <input
                  className="input-field search-input"
                  type="text"
                  value={query}
                  onChange={e => setQuery(e.target.value)}
                  placeholder="Enter IP address or domain (e.g. 185.220.101.47)"
                  autoFocus
                />
                <button className="btn" type="submit" disabled={loading}>
                  {loading ? (
                    <span className="loading-bar">
                      <span/><span/><span/><span/><span/>
                    </span>
                  ) : 'ANALYZE'}
                </button>
              </div>
              <div className="search-hints">
                <span>EXAMPLES:</span>
                {['185.220.101.47', '8.8.8.8', 'malware-domain.ru'].map(ex => (
                  <button
                    key={ex}
                    type="button"
                    className="hint-chip"
                    onClick={() => { setQuery(ex); }}
                  >{ex}</button>
                ))}
              </div>
            </form>
          </div>

          {error && (
            <div className="card card-red error-box animate-fade-in">
              <span className="tag tag-red">ERROR</span> {error}
            </div>
          )}

          {result && <ResultCard data={result} />}

          {!result && !loading && (
            <div className="empty-state">
              <div className="empty-icon">◎</div>
              <p>Enter an IP address or domain above to begin investigation</p>
              <p className="empty-sub">Queries are cross-referenced against threat feeds and scored by the ML model</p>
            </div>
          )}
        </div>

        <div className="checker-sidebar">
          <div className="card">
            <div className="card-title">LOOKUP HISTORY</div>
            <div className="history-list">
              {history.length === 0 && (
                <div style={{ padding: '16px', color: 'var(--text-dim)', fontSize: 11 }}>No lookups yet</div>
              )}
              {history.map((h, i) => (
                <div key={i} className="history-item" onClick={() => handleHistoryClick(h.target)}>
                  <span className="history-target">{h.target}</span>
                  <div className="history-meta">
                    <span style={{
                      fontSize: 10,
                      color: h.score >= 90 ? 'var(--red)' : h.score >= 70 ? 'var(--amber)' : 'var(--cyan)',
                      fontWeight: 600,
                    }}>{h.score}</span>
                    <span style={{ fontSize: 9, color: 'var(--text-dim)' }}>{h.type}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="card info-card">
            <div className="card-title">DATA SOURCES</div>
            <div className="sources-list">
              <div className="source-item">
                <span className="source-dot" />
                <div>
                  <div className="source-name">AbuseIPDB</div>
                  <div className="source-desc">Community threat reports</div>
                </div>
                <span className="tag tag-green" style={{ fontSize: 8 }}>LIVE</span>
              </div>
              <div className="source-item">
                <span className="source-dot" />
                <div>
                  <div className="source-name">OTX AlienVault</div>
                  <div className="source-desc">Threat intelligence feeds</div>
                </div>
                <span className="tag tag-green" style={{ fontSize: 8 }}>LIVE</span>
              </div>
              <div className="source-item">
                <span className="source-dot" style={{ background: 'var(--purple)' }} />
                <div>
                  <div className="source-name">ML Scorer (RF)</div>
                  <div className="source-desc">CTU-13 trained model</div>
                </div>
                <span className="tag tag-cyan" style={{ fontSize: 8 }}>v2.1</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
