// SPDX-License-Identifier: Apache-2.0

import './index.css'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { setNonce } from 'get-nonce'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { Toasts } from '@/components/ui/overlay'
import { ApiError } from '@/lib/api'
import { App } from './app'

// Dialogs lock scrolling with a style element, which the Content-Security-Policy
// allows only with this page's nonce.
setNonce(document.querySelector<HTMLMetaElement>('meta[name=csp-nonce]')?.content ?? '')

const client = new QueryClient({ defaultOptions: { queries: { staleTime: 5000, retry: (n, e) => n < 2 && !(e instanceof ApiError && e.status > 0 && e.status < 500) } } })

createRoot(document.getElementById('root')!).render(<StrictMode><QueryClientProvider client={client}><Toasts><App /></Toasts></QueryClientProvider></StrictMode>)
