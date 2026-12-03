// SPDX-License-Identifier: Apache-2.0

import { useQuery } from '@tanstack/react-query'
import { Boxes, FolderKanban, Server, ShieldAlert, ShieldCheck, Workflow } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router'
import { Input } from '@/components/ui/form'
import { Dialog } from '@/components/ui/overlay'
import { Alert } from '@/components/ui/surface'
import { api, call, message, type S } from '@/lib/api'

const kinds = { project: ['Projects', FolderKanban], rule: ['Sync rules', Workflow], image: ['Images', Boxes], finding: ['Images with this vulnerability', ShieldAlert], risk: ['Accepted risks', ShieldCheck], registry: ['Source registries', Server] } as const

function target(r: S['SearchResult']): string {
  const p = `/p/${r.projectId}`
  return { project: p, rule: `${p}/rules/${r.id}`, image: `${p}/images/${r.id}`, finding: `${p}/images/${r.id}`, risk: `${p}/risks/${r.id}`, registry: '/platform/registries' }[r.kind]
}

export function useDebounced<T>(v: T, ms: number): T {
  const [d, set] = useState(v)
  useEffect(() => { const t = setTimeout(() => set(v), ms); return () => clearTimeout(t) }, [v, ms])
  return d
}

export function SearchDialog({ open, set }: { open: boolean; set: (o: boolean) => void }) {
  const [text, setText] = useState('')
  const q = useDebounced(text.trim(), 250)
  const go = useNavigate()
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement
      if (e.key === '/' && !e.ctrlKey && !e.metaKey && !/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) && !document.querySelector('[role=dialog]')) { e.preventDefault(); set(true) }
    }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  }, [set])
  const r = useQuery({ queryKey: ['search', q], enabled: open && q.length >= 2, queryFn: () => call(api.GET('/search', { params: { query: { q } } })) })
  return (
    <Dialog open={open} onOpenChange={(o) => { set(o); if (!o) setText('') }} title="Search" description="Images, sync rules, digests, CVEs, and accepted risks.">
      <Input autoFocus type="search" aria-label="Search" placeholder="nginx, CVE-2026-0001, sha256:…" value={text} onChange={(e) => setText(e.target.value)} />
      <div className="mt-4 min-h-40 space-y-4" aria-live="polite">
        {q.length < 2 ? <p className="text-sm text-muted">Type at least two characters.</p> : r.error ? <Alert tone="error">{message(r.error)}</Alert> : r.data && !r.data.length ? <p className="text-sm text-muted">Nothing matches “{q}” in what you can open.</p> : null}
        {r.data && Object.entries(kinds).map(([kind, [title, Icon]]) => {
          const list = r.data.filter((x) => x.kind === kind)
          if (!list.length) return null
          return <section key={kind}><h3 className="mb-1 text-xs font-semibold text-muted">{title}</h3><ul>{list.map((x) => <li key={x.kind + x.id + x.title}>
            <button type="button" className="flex w-full items-center gap-3 rounded-lg px-2 py-2 text-left hover:bg-subtle" onClick={() => { set(false); setText(''); go(target(x)) }}><Icon className="size-4 shrink-0 text-muted" aria-hidden /><span className="min-w-0"><span className="block truncate text-sm font-medium">{x.title}</span><span className="block truncate text-xs text-muted">{x.detail}</span></span></button></li>)}</ul></section>
        })}
      </div>
    </Dialog>
  )
}
