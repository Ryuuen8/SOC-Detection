import React from 'react'
import { createRoot } from 'react-dom/client'
import App from './App.jsx'
import ErrorBoundary from './components/ErrorBoundary.jsx'
import './index.css'
import './investigation.css'
import './auth-gate.css'
import {AuthProvider} from './auth/AuthContext.jsx'
createRoot(document.getElementById('root')).render(<React.StrictMode><ErrorBoundary><AuthProvider><App /></AuthProvider></ErrorBoundary></React.StrictMode>)
