import React, { useEffect, useState } from 'react'
import { createBrowserRouter, RouterProvider, Outlet } from 'react-router-dom'
import Sidebar from './components/Sidebar'
import Dashboard from './pages/Dashboard'
import IPChecker from './pages/IPChecker'
import Timeline from './pages/Timeline'
import Watchlist from './pages/Watchlist'
import LiveFeed from './pages/LiveFeed'
import { getAlerts } from './services/api'
import './App.css'

export default function App() {
  const [alertCount, setAlertCount] = useState(0)

  useEffect(() => {
    // Update clock
    const clockEl = document.getElementById('clock')
    const tick = () => {
      if (clockEl) clockEl.textContent = new Date().toLocaleTimeString('en-US', { hour12: false })
    }
    tick()
    const clockInterval = setInterval(tick, 1000)

    // Poll alerts (FIXED: every 5 seconds, count ALL open alerts)
    const pollAlerts = async () => {
      try {
        const data = await getAlerts()
        // Count ALL open alerts (backend already filters status == "open")
        setAlertCount(Array.isArray(data) ? data.length : 0)
      } catch {
        setAlertCount(0)
      }
    }
    pollAlerts()
    // CHANGED: 5 seconds (was 30000ms)
    const alertInterval = setInterval(pollAlerts, 5000)

    return () => {
      clearInterval(clockInterval)
      clearInterval(alertInterval)
    }
  }, [])

  // Layout uses closure to access alertCount
  const Layout = () => (
    <div className="app-shell">
      <Sidebar alertCount={alertCount} />
      <main className="main-content">
        <Outlet />
      </main>
    </div>
  )

  const router = createBrowserRouter(
    [
      {
        path: '/',
        element: <Layout />,
        children: [
          { index: true, element: <Dashboard /> },
          { path: 'checker', element: <IPChecker /> },
          { path: 'timeline', element: <Timeline /> },
          { path: 'watchlist', element: <Watchlist /> },
          { path: 'livefeed', element: <LiveFeed /> },
        ]
      }
    ],
    { future: { v7_startTransition: true, v7_relativeSplatPath: true } }
  )

  return <RouterProvider router={router} />
}
