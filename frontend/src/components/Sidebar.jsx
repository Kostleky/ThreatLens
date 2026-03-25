import React, { useState, useEffect } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import './Sidebar.css'

const NAV_ITEMS = [
  { path: '/',          icon: '⬡', label: 'Dashboard',  desc: 'Live Overview' },
  { path: '/checker',   icon: '◎', label: 'IP Checker',  desc: 'Investigate Target' },
  { path: '/timeline',  icon: '◈', label: 'Timeline',    desc: 'Attack Trends' },
  { path: '/watchlist', icon: '◇', label: 'Watchlist',   desc: 'Monitor & Alert' },
  { path: '/livefeed',  icon: '◉', label: 'Live Feed',   desc: 'Real-time Threats' },
]

export default function Sidebar({ alertCount = 0 }) {
  const [open, setOpen] = useState(false)
  const location = useLocation()

  // Close mobile nav on route change
  useEffect(() => setOpen(false), [location.pathname])

  return (
    <nav className={`sidebar ${open ? 'open' : ''}`}>
      <button
        className={`mobile-toggle ${open ? 'open' : ''}`}
        aria-expanded={open}
        aria-label={open ? 'Close menu' : 'Open menu'}
        onClick={() => setOpen(!open)}
      >
        ☰
      </button>
      <div className="sidebar-logo">
        <div className="logo-icon">TL</div>
        <div className="logo-text">
          <span className="logo-main">ThreatLens</span>
          <span className="logo-sub">SOC Dashboard v1.0</span>
        </div>
      </div>

      <div className="sidebar-status">
        <span className="dot-live" />
        <span className="status-text">FEEDS ACTIVE</span>
        <span className="status-time" id="clock" />
      </div>

      <ul className="nav-list">
        {NAV_ITEMS.map(item => (
          <li key={item.path}>
            <NavLink
              to={item.path}
              end={item.path === '/'}
              className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
            >
              <span className="nav-icon">{item.icon}</span>
              <span className="nav-label">
                <span className="nav-main">{item.label}</span>
                <span className="nav-desc">{item.desc}</span>
              </span>
              {item.path === '/watchlist' && alertCount > 0 && (
                <span className="alert-badge">{alertCount}</span>
              )}
              <span className="nav-arrow">›</span>
            </NavLink>
          </li>
        ))}
      </ul>

      <div className="sidebar-footer">
        <div className="footer-item">
          <span className="footer-label">System</span>
          <span className="footer-value green">NOMINAL</span>
        </div>
        <div className="footer-item">
          <span className="footer-label">Next Scan</span>
          <span className="footer-value cyan" id="next-scan">58:32</span>
        </div>
        <div className="footer-item">
          <span className="footer-label">Uptime</span>
          <span className="footer-value">99.8%</span>
        </div>
      </div>
    </nav>
  )
}
