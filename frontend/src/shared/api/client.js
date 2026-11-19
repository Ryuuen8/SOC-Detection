const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '/api').replace(/\/$/, '')

export function getSavedApiKey() {
  return window.localStorage.getItem('siem-api-key') || ''
}

export function saveApiKey(value) {
  const key = value.trim()
  if (key) window.localStorage.setItem('siem-api-key', key)
  else window.localStorage.removeItem('siem-api-key')
}

async function request(path, options = {}) {
  const headers = new Headers(options.headers || {})
  const key = getSavedApiKey()
  if (key) headers.set('X-API-Key', key)
  const response = await fetch(`${API_BASE_URL}${path}`, { ...options, headers })
  if (!response.ok) {
    throw new Error(`Request failed (${response.status})`)
  }
  return response.json()
}

export const getHealth = () => request('/v1/health')
export const getAlerts = (limit = 100) => request(`/v1/alerts?limit=${limit}`)
export const getRules = () => request('/v1/rules')
export const getEvents = (filters = {}) => {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined && value !== null && String(value).trim()) params.set(key, String(value).trim())
  }
  return request(`/v1/events?${params.toString()}`)
}
