import React from 'react'
import { createRoot } from 'react-dom/client'
import App from './App.jsx'
import { ApiKeyProvider } from './shared/api/ApiKeyContext.jsx'
import './styles.css'

createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <ApiKeyProvider>
      <App />
    </ApiKeyProvider>
  </React.StrictMode>,
)
