// SPDX-License-Identifier: Apache-2.0

import { useEffect, useState } from 'react'

export type Theme = 'light' | 'dark' | 'system'
function read(): Theme { try { const t = localStorage.getItem('theme'); return t === 'light' || t === 'dark' ? t : 'system' } catch { return 'system' } }

export function useTheme() {
  const [theme, set] = useState<Theme>(read)
  useEffect(() => {
    const m = matchMedia('(prefers-color-scheme: dark)')
    const apply = () => document.documentElement.classList.toggle('dark', theme === 'dark' || (theme === 'system' && m.matches))
    try { if (theme === 'system') localStorage.removeItem('theme'); else localStorage.setItem('theme', theme) } catch { /* only this page view remembers it */ }
    apply()
    m.addEventListener('change', apply)
    return () => m.removeEventListener('change', apply)
  }, [theme])
  return [theme, set] as const
}
