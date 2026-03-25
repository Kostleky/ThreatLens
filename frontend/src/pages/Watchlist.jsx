import React, { useEffect, useState } from 'react'
import { getWatchlist, addToWatchlist, removeFromWatchlist, getAlerts, checkWatchlistAgainstDB1 } from '../services/api'
import './Watchlist.css'

export default function Watchlist() {
  const [watchlist, setWatchlist] = useState([])
  const [alerts, setAlerts] = useState([])
  const [newIp, setNewIp] = useState('')
  const [adding, setAdding] = useState(false)
  const [removeId, setRemoveId] = useState(null)
  const [msg, setMsg] = useState(null)
  const [error, setError] = useState(null)

  const load = async () => {
    try {
      const [wl, al] = await Promise.all([getWatchlist(), getAlerts()])
      setWatchlist(Array.isArray(wl) ? wl : [])
      setAlerts(Array.isArray(al) ? al : [])
      
      // Check watchlist against DB1 for new threats
      try {
        await checkWatchlistAgainstDB1()
        // Reload alerts after check to get all alerts including newly created ones
        const updatedAlerts = await getAlerts()
        setAlerts(Array.isArray(updatedAlerts) ? updatedAlerts : [])
      } catch (e) {
        console.log('Watchlist check issue:', e.message)
        // Continue - don't block on check errors
      }
      
      setError(null)
    } catch (err) {
      setError(err.message)
    }
  }

  useEffect(() => { load() }, [])

  const handleAdd = async (e) => {
    e?.preventDefault()
    if (!newIp.trim()) return
    setAdding(true)
    try {
      await addToWatchlist(newIp.trim().toLowerCase())
      await load()
      
      // Check this IP immediately after adding
      try {
        await checkWatchlistAgainstDB1()
      } catch (e) {
        console.log('Immediate check failed:', e.message)
      }
      
      setMsg({ type: 'success', text: `${newIp} added to watchlist. Checking threats...` })
    } catch (err) {
      setMsg({ type: 'info', text: err.message })
    }
    setNewIp('')
    setAdding(false)
    setTimeout(() => setMsg(null), 3000)
  }

  const handleRemove = async (item) => {
    setRemoveId(item.id)
    try {
      await removeFromWatchlist(item.id)
      setWatchlist(prev => prev.filter(w => w.id !== item.id))
      setMsg({ type: 'info', text: `${item.ip} removed from watchlist` })
    } catch (err) {
      setMsg({ type: 'info', text: err.message })
    }
    setRemoveId(null)
    setTimeout(() => setMsg(null), 3000)
  }

  const unread = alerts.filter(a => !a.read).length

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <div className="breadcrumb">THREATLENS <span>/</span> WATCHLIST</div>
        <h1>MONITOR & <span>ALERT</span></h1>
        <p>ADD IPs TO MONITOR — AUTOMATIC ALERTS WHEN THEY APPEAR IN NEW FEEDS</p>
      </div>
      {error && (
        <div className="card card-red" style={{ marginBottom: 16, padding: 12 }}>
          Backend error: {error}
        </div>
      )}

      {msg && (
        <div className={`msg-bar ${msg.type} animate-fade-in`}>
          <span>{msg.type === 'success' ? '✓' : 'ℹ'}</span> {msg.text}
        </div>
      )}

      <div className="watchlist-layout">
        <div className="watchlist-main">
          {/* Add form */}
          <div className="card">
            <div className="card-title">ADD TO WATCHLIST</div>
            <form className="add-form" onSubmit={handleAdd}>
              <span className="search-prompt">+</span>
              <input
                className="input-field"
                style={{ flex: 1 }}
                type="text"
                value={newIp}
                onChange={e => setNewIp(e.target.value)}
                placeholder="Enter IP address to monitor (e.g. 1.2.3.4)"
              />
              <button className="btn" type="submit" disabled={adding}>
                {adding ? 'ADDING...' : 'ADD IP'}
              </button>
            </form>
          </div>

          {/* Watchlist table */}
          <div className="card">
            <div className="card-title">
              MONITORED IPs
              <span className="card-sub">{watchlist.length} ENTRIES</span>
            </div>
            {watchlist.length === 0 ? (
              <div style={{ padding: 40, textAlign: 'center', color: 'var(--text-dim)', fontSize: 12 }}>
                No IPs on watchlist. Add one above.
              </div>
            ) : (
              <table className="threat-table">
                <thead>
                  <tr>
                    <th>IP ADDRESS</th>
                    <th>ADDED</th>
                    <th>LAST SCORE</th>
                    <th>ATTACK TYPE</th>
                    <th>STATUS</th>
                    <th>ACTION</th>
                  </tr>
                </thead>
                <tbody>
                  {watchlist.map((w, i) => (
                    <tr key={i}>
                      <td className="ip-cell">{w.ip}</td>
                      <td style={{ color: 'var(--text-dim)' }}>{w.added}</td>
                      <td>
                        <span style={{
                          color: w.score >= 90 ? 'var(--red)' : w.score >= 70 ? 'var(--amber)' : typeof w.score === 'number' ? 'var(--cyan)' : 'var(--text-dim)',
                          fontWeight: 600,
                        }}>{w.score}</span>
                      </td>
                      <td style={{ color: 'var(--text-secondary)' }}>{w.type}</td>
                      <td><span className="tag tag-green" style={{ fontSize: 9 }}>{w.status}</span></td>
                      <td>
                        <button
                          className="btn btn-danger"
                          style={{ padding: '4px 10px', fontSize: 9 }}
                          onClick={() => handleRemove(w)}
                          disabled={removeId === w.id}
                        >
                          {removeId === w.id ? '...' : 'REMOVE'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* Alerts panel */}
        <div className="alerts-panel">
          <div className="card">
            <div className="card-title">
              <span className="dot-live" style={{ width: 6, height: 6 }} />
              ALERTS
              {unread > 0 && <span className="alert-badge">{unread}</span>}
              <span className="card-sub">RECENT</span>
            </div>
            <div className="alerts-list">
              {alerts.length === 0 && (
                <div style={{ padding: '20px 16px', color: 'var(--text-dim)', fontSize: 11 }}>No alerts</div>
              )}
              {alerts.map((a, i) => (
                <div key={i} className={`alert-item ${a.severity} ${a.read ? 'read' : ''}`}>
                  <div className="alert-header">
                    <span className="alert-ip">{a.ip}</span>
                    <span className="alert-time">{a.time}</span>
                  </div>
                  <div className="alert-msg">{a.message}</div>
                  <span className={`tag tag-${a.severity === 'critical' ? 'red' : a.severity === 'high' ? 'amber' : 'cyan'}`}
                    style={{ fontSize: 8, marginTop: 4, display: 'inline-block' }}>
                    {a.severity.toUpperCase()}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
