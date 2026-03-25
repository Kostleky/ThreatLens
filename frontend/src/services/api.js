import axios from 'axios'

const api1 = axios.create({ baseURL: '/api1', timeout: 10000 })
const api2 = axios.create({ baseURL: '/api2', timeout: 10000 })

const unwrap = (r) => {
  if (!r) return null
  const body = r.data
  return body && body.data !== undefined ? body.data : body
}

const normalizeError = (error, fallbackMessage) => {
  const detail = error?.response?.data?.detail
  const message = Array.isArray(detail) ? detail.map(d => d.msg).join(', ') : detail
  return new Error(message || error?.message || fallbackMessage)
}

// --- API 1: Collector & ML ---
export const fetchLiveFeeds = async (page = 1, limit = 50, attackType = null, minScore = 0, ipSearch = null) => {
  try {
    let url = `/feeds/live?page=${page}&limit=${limit}`
    if (minScore > 0) url += `&min_score=${minScore}`
    if (attackType && attackType !== 'All') url += `&attack_type=${encodeURIComponent(attackType)}`
    if (ipSearch && ipSearch.trim()) url += `&ip_search=${encodeURIComponent(ipSearch.trim())}`
    
    const response = await api1.get(url)
    const res = response.data
    
    if (!res || !res.data || !Array.isArray(res.data)) return { data: [], pagination: { page: 1, limit: 50, total: 0, total_pages: 0 } }
    
    // Normalize to frontend shape
    return {
      data: res.data.map(item => ({
        ip: item.ip || item.IP || item.address,
        country: item.country || item.Country || '??',
        attack_type: item.attack_types && item.attack_types.length > 0 
          ? item.attack_types.join(' / ') 
          : 'Unknown',
        score: item.confidence ?? item.score ?? 0,
        reports: item.reports ?? 0,
        last_seen: item.last_seen || item.created_at || null,
        latitude: item.latitude,
        longitude: item.longitude,
        has_real_coordinates: item.has_real_coordinates ?? false,
        attack_types: item.attack_types || []
      })),
      pagination: res.pagination || { page: 1, limit: 50, total: 0, total_pages: 0 }
    }
  } catch (error) {
    throw normalizeError(error, 'Unable to fetch live feeds')
  }
}

export const fetchTimeline = async (days = 7) => {
  try {
    const response = await api1.get(`/feeds/timeline?days=${days}`)
    const res = response.data
    return {
      labels: res.labels || [],
      series: res.series || {}
    }
  } catch (error) {
    throw normalizeError(error, 'Unable to fetch timeline')
  }
}

export const fetchTop10 = async () => {
  try {
    const response = await api1.get('/feeds/top10')
    const res = response.data
    const data = res.data || []
    return Array.isArray(data)
      ? data.map(item => ({
          ip: item.ip,
          country: item.country || 'Unknown',
          attack_type: (item.attack_types && item.attack_types[0]) || item.attack_type || 'unknown',
          score: item.confidence ?? 0,
          reports: item.reports ?? 0,
          last_seen: item.created_at || null,
          latitude: item.latitude,
          longitude: item.longitude,
          has_real_coordinates: item.has_real_coordinates ?? false,
          attack_types: item.attack_types || []
        }))
      : []
  } catch (error) {
    throw normalizeError(error, 'Unable to fetch top threats')
  }
}

export const refreshFeeds = async () => {
  try {
    return await api1.post('/feeds/refresh').then(unwrap)
  } catch (error) {
    throw normalizeError(error, 'Unable to refresh feeds')
  }
}

export const fetchStats = async () => {
  try {
    const response = await api1.get('/feeds/stats')
    const res = response.data
    return res.data || { total_threats: 0, high_severity: 0, active_sources: 0 }
  } catch (error) {
    throw normalizeError(error, 'Unable to fetch statistics')
  }
}

export const fetchSources = async () => {
  try {
    const response = await api1.get('/feeds/sources')
    const res = response.data
    const data = res.data || []
    return Array.isArray(data) ? data : []
  } catch (error) {
    throw normalizeError(error, 'Unable to fetch sources')
  }
}

export const checkIPAbuseDB = async (ip) => {
  try {
    const data = await api1.get(`/feeds/check/${encodeURIComponent(ip)}`).then(unwrap)
    if (data.error) {
      throw new Error(data.error)
    }
    
    // Normalize response to consistent format for frontend display
    // Handle both old and new response formats
    return {
      // Basic identification
      target: data.ip || data.ipAddress || ip,
      ip: data.ip || data.ipAddress || ip,
      country: data.country || data.countryName || '—',
      countryCode: data.countryCode || '—',
      
      // Network identification
      isp: data.isp || 'Unknown',
      domain: data.domain || 'N/A',
      usageType: data.usageType || 'Unknown',
      hostnames: data.hostnames || [],
      
      // Report data
      totalReports: data.totalReports || 0,
      total_reports: data.totalReports || 0,
      lastReportedAt: data.lastReportedAt || 'Never',
      last_seen: data.lastReportedAt || '—',
      lastSeen: data.lastReportedAt || '—',
      first_seen: '—',
      firstSeen: '—',
      
      // Security scoring
      abuseConfidenceScore: data.abuseConfidenceScore || 0,
      score: data.abuseConfidenceScore || 0,
      abuse_score: data.abuseConfidenceScore || 0,
      confidence_score: data.abuseConfidenceScore || 0,
      
      // Tags and categories
      abuseConfidenceCategory: data.abuseConfidenceCategory || [],
      
      // Whitelist/special status
      isWhitelisted: data.isWhitelisted || false,
      is_whitelisted: data.isWhitelisted || false,
      
      // Fallback tags for compatibility (extracted from categories)
      attack_type: data.abuseConfidenceCategory?.[0] || '—',
      type: data.abuseConfidenceCategory?.[0] || '—',
      is_tor: false,
      is_vpn: false,
      is_proxy: false,
      
      // Report details summary
      reports_summary: data.reports || { count: 0, latest_report_date: null, categories: [] },
      
      // ML model fallback
      ml_label: (data.abuseConfidenceScore || 0) >= 90 ? 'MALICIOUS' : (data.abuseConfidenceScore || 0) >= 70 ? 'SUSPICIOUS' : 'UNKNOWN',
      ml_confidence: Math.round((data.abuseConfidenceScore || 0) * 0.97)
    }
  } catch (error) {
    throw normalizeError(error, 'Unable to check IP on AbuseIPDB')
  }
}

// --- API 2: Investigator & Alerting ---
export const lookupTarget = (target) => {
  try {
    return api2.get(`/lookup?query=${encodeURIComponent(target)}`).then(unwrap)
  } catch (error) {
    throw normalizeError(error, 'Unable to run lookup')
  }
}

export const getWatchlist = async () => {
  try {
    const r = await api2.get('/watchlist')
    const items = unwrap(r)
    if (!Array.isArray(items)) return []
    return items.map(i => ({ id: i.id, ip: i.value, added: i.created_at || null, score: i.score ?? null, type: i.type, status: (i.status || '').toUpperCase() }))
  } catch (error) {
    throw normalizeError(error, 'Unable to fetch watchlist')
  }
}

export const addToWatchlist = (ip) => {
  try {
    return api2.post('/watchlist', { value: ip }).then(unwrap)
  } catch (error) {
    throw normalizeError(error, 'Unable to add watchlist item')
  }
}

export const removeFromWatchlist = async (id) => {
  try {
    return await api2.delete(`/watchlist/${id}`).then(unwrap)
  } catch (error) {
    throw normalizeError(error, 'Unable to remove watchlist item')
  }
}

export const getAlerts = async () => {
  try {
    const r = await api2.get('/alerts')
    const items = unwrap(r)
    if (!Array.isArray(items)) return []
    return items.map(a => ({ id: a.id, ip: a.watchlist_value || a.value || a.ip, message: a.message, severity: a.severity, time: a.created_at || null, read: false }))
  } catch (error) {
    throw normalizeError(error, 'Unable to fetch alerts')
  }
}

export const checkWatchlistAgainstDB1 = async () => {
  try {
    const alerts = await api2.post('/alerts/check-watchlist').then(unwrap)
    if (!Array.isArray(alerts)) return []
    return alerts.map(a => ({ 
      id: a.id, 
      ip: a.watchlist_value || a.value || a.ip, 
      message: a.message, 
      severity: a.severity, 
      time: a.created_at || null, 
      read: false 
    }))
  } catch (error) {
    throw normalizeError(error, 'Unable to check watchlist')
  }
}

