import React, { useEffect, useState } from 'react'
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip,
  Legend, ResponsiveContainer
} from 'recharts'
import { fetchTimeline } from '../services/api'
import './Timeline.css'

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

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null
  return (
    <div className="chart-tooltip">
      <div className="tooltip-label">{label}</div>
      {payload.map(p => (
        <div key={p.dataKey} className="tooltip-row">
          <span className="tooltip-dot" style={{ background: p.color }} />
          <span className="tooltip-name">{p.dataKey}</span>
          <span className="tooltip-value">{p.value.toLocaleString()}</span>
        </div>
      ))}
    </div>
  )
}

function buildChartData(series, labels) {
  return labels.map((label, i) => {
    const row = { name: label }
    Object.entries(series).forEach(([type, vals]) => { row[type] = vals[i] })
    return row
  })
}

export default function Timeline() {
  const [days, setDays] = useState(7)
  const [data, setData] = useState([])
  const [loading, setLoading] = useState(true)
  const [totals, setTotals] = useState({})
  const [colors, setColors] = useState({})
  const [error, setError] = useState(null)

  const load = async (d) => {
    setLoading(true)
    try {
      const res = await fetchTimeline(d)
      if (!res?.series || !res?.labels) {
        throw new Error('Invalid timeline response')
      }
      // Generate colors dynamically from actual backend attack types
      const colorMap = {}
      const types = Object.keys(res.series)
      types.forEach((type, idx) => {
        colorMap[type] = COLOR_PALETTE[idx % COLOR_PALETTE.length]
      })
      setColors(colorMap)
      
      setData(buildChartData(res.series, res.labels))
      const t = {}
      Object.entries(res.series).forEach(([type, vals]) => {
        t[type] = vals.reduce((a, b) => a + b, 0)
      })
      setTotals(t)
      setError(null)
    } catch (err) {
      setError(err.message)
      setData([])
      setTotals({})
      setColors({})
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load(days) }, [days])

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <div className="breadcrumb">THREATLENS <span>/</span> TIMELINE</div>
        <h1>ATTACK <span>TRENDS</span></h1>
        <p>TEMPORAL ANALYSIS OF ATTACK PATTERNS BY TYPE</p>
      </div>
      {error && (
        <div className="card card-red" style={{ marginBottom: 16, padding: 12 }}>
          Backend error: {error}
        </div>
      )}

      {/* Totals row */}
      <div className="stats-grid">
        {Object.entries(totals).map(([type, total]) => (
          <div className="stat-card" key={type}>
            <div className="stat-label">{type}</div>
            <div className="stat-value" style={{ color: colors[type] || 'var(--cyan)', fontSize: 24 }}>
              {total.toLocaleString()}
            </div>
            <div className="stat-sub">last {days} days</div>
          </div>
        ))}
      </div>

      {/* Main chart */}
      <div className="card chart-card">
        <div className="chart-header">
          <div className="card-title">ATTACK VOLUME BY TYPE</div>
          <div className="days-toggle">
            {[7, 30].map(d => (
              <button
                key={d}
                className={`toggle-btn ${days === d ? 'active' : ''}`}
                onClick={() => setDays(d)}
              >
                {d}D
              </button>
            ))}
          </div>
        </div>

        {loading ? (
          <div className="chart-loading">
            <div className="loading-bar">
              <span/><span/><span/><span/><span/>
            </div>
            <span>LOADING FEED DATA...</span>
          </div>
        ) : (
          <div className="chart-wrap">
            <ResponsiveContainer width="100%" height={340}>
              <AreaChart data={data} margin={{ top: 10, right: 30, left: 0, bottom: 0 }}>
                <defs>
                  {Object.entries(colors).map(([type, color]) => (
                    <linearGradient key={type} id={`grad-${type.replace(/\s/g, '')}`} x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={color} stopOpacity={0.3} />
                      <stop offset="95%" stopColor={color} stopOpacity={0.02} />
                    </linearGradient>
                  ))}
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.04)" vertical={false} />
                <XAxis
                  dataKey="name"
                  tick={{ fill: 'var(--text-dim)', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                  axisLine={{ stroke: 'var(--border)' }}
                  tickLine={false}
                />
                <YAxis
                  tick={{ fill: 'var(--text-dim)', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                  axisLine={false}
                  tickLine={false}
                  tickFormatter={v => v >= 1000 ? `${(v/1000).toFixed(1)}k` : v}
                />
                <Tooltip content={<CustomTooltip />} />
                <Legend
                  wrapperStyle={{ fontSize: 10, fontFamily: 'JetBrains Mono', paddingTop: 16 }}
                  iconType="circle"
                  iconSize={8}
                />
                {Object.entries(colors).map(([type, color]) => (
                  <Area
                    key={type}
                    type="monotone"
                    dataKey={type}
                    stroke={color}
                    strokeWidth={1.5}
                    fill={`url(#grad-${type.replace(/\s/g, '')})`}
                    dot={false}
                    activeDot={{ r: 4, fill: color, stroke: 'var(--bg-primary)', strokeWidth: 2 }}
                  />
                ))}
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {/* Daily breakdown table */}
      <div className="card mt-16">
        <div className="card-title">DAILY BREAKDOWN</div>
        <table className="threat-table">
          <thead>
            <tr>
              <th>DAY</th>
              {Object.keys(colors).map(t => <th key={t}>{t.toUpperCase()}</th>)}
              <th>TOTAL</th>
            </tr>
          </thead>
          <tbody>
            {data.map((row, i) => {
              const total = Object.keys(colors).reduce((s, t) => s + (row[t] || 0), 0)
              return (
                <tr key={i}>
                  <td style={{ color: 'var(--text-secondary)' }}>{row.name}</td>
                  {Object.entries(colors).map(([type, color]) => (
                    <td key={type} style={{ color }}>{(row[type] || 0).toLocaleString()}</td>
                  ))}
                  <td style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{total.toLocaleString()}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}
