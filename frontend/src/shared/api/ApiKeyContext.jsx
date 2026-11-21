import { createContext, useCallback, useContext, useMemo, useState } from 'react'
import { getSavedApiKey, saveApiKey } from './client.js'

const ApiKeyContext = createContext(null)

export function ApiKeyProvider({ children }) {
  const [apiKey, setApiKeyState] = useState(getSavedApiKey)
  const setApiKey = useCallback((value) => {
    saveApiKey(value)
    setApiKeyState(getSavedApiKey())
  }, [])
  const value = useMemo(() => ({ apiKey, setApiKey }), [apiKey, setApiKey])
  return <ApiKeyContext.Provider value={value}>{children}</ApiKeyContext.Provider>
}

export function useApiKey() {
  const context = useContext(ApiKeyContext)
  if (!context) throw new Error('useApiKey must be used within an ApiKeyProvider')
  return context
}
