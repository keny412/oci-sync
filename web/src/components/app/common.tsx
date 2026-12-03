// SPDX-License-Identifier: Apache-2.0

import { AlertTriangle, Ban, Check, CheckCircle2, Clock, Copy, Flame, HelpCircle, Loader2, ShieldAlert, ShieldX, XCircle } from 'lucide-react'
import { type ReactNode, useEffect, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Alert, Badge, Loading, type Tone } from '@/components/ui/surface'
import { Actions, Dialog, useToast } from '@/components/ui/overlay'
import { ApiError, message } from '@/lib/api'
import { ago, plural, utc } from '@/lib/format'
import { word } from '@/lib/risk'

export function Page({ title, hint, action, children }: { title: string; hint?: ReactNode; action?: ReactNode; children: ReactNode }) {
  useEffect(() => { document.title = `${title} · OCI Sync` }, [title])
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0"><h1 className="text-2xl font-semibold tracking-tight break-words">{title}</h1>{hint && <p className="mt-1 max-w-prose text-muted">{hint}</p>}</div>
        {action && <div className="flex flex-wrap gap-2">{action}</div>}
      </div>
      {children}
    </div>
  )
}

/** Shows a query's skeleton, its error, or its data. */
export function Load<T>({ q, children, rows }: { q: { data?: T; error: unknown; refetch?: () => unknown }; children: (d: T) => ReactNode; rows?: number }) {
  if (q.data !== undefined) return <>{children(q.data)}</>
  if (q.error) return <Failure error={q.error} retry={q.refetch} />
  return <Loading rows={rows} />
}

export function Failure({ error, retry }: { error: unknown; retry?: () => unknown }) {
  const e = error instanceof ApiError ? error : null
  return (
    <div className="p-5"><Alert tone="error" title={e?.status === 403 ? 'You do not have access to this' : e?.status === 404 ? 'Not found' : 'This could not be loaded'}>
      {e?.status !== 403 && e?.status !== 404 && <p>{message(error)}</p>}
      {e?.requestId && <p className="text-xs">Request {e.requestId}</p>}
      {retry && e?.status !== 403 && e?.status !== 404 && <Button variant="link" className="!text-current" onClick={() => retry()}>Try again</Button>}
    </Alert></div>
  )
}

export function FormError({ error }: { error: unknown }) { return error ? <Alert tone="error">{message(error)}</Alert> : null }

const rank: Record<string, Tone> = { critical: 'critical', high: 'high', medium: 'medium', low: 'low', unknown: 'neutral' }
export function Severity({ s, rated = true }: { s: string; rated?: boolean }) {
  const label = s === 'unknown' ? 'Unrated' : s.charAt(0).toUpperCase() + s.slice(1)
  return <Badge tone={rank[s] ?? 'neutral'} title={rated ? undefined : 'No source rated it, so it counts as High'}>{label}{!rated && s !== 'unknown' && ' (unrated)'}</Badge>
}

export function Kev() { return <Badge tone="critical" title="CISA lists it as known to be exploited"><Flame aria-hidden />KEV</Badge> }

const icons: Record<string, [Tone, ReactNode]> = {
  pushed: ['good', <CheckCircle2 key="i" aria-hidden />], passed: ['good', <Check key="i" aria-hidden />], done: ['good', <CheckCircle2 key="i" aria-hidden />], validated: ['good', <CheckCircle2 key="i" aria-hidden />], active: ['good', <CheckCircle2 key="i" aria-hidden />],
  blocked: ['critical', <Ban key="i" aria-hidden />], rejected: ['critical', <XCircle key="i" aria-hidden />], not_pushed: ['critical', <Ban key="i" aria-hidden />], failed: ['critical', <XCircle key="i" aria-hidden />], expired: ['high', <Clock key="i" aria-hidden />],
  incomplete: ['medium', <AlertTriangle key="i" aria-hidden />], untrusted: ['high', <ShieldX key="i" aria-hidden />], unsupported: ['neutral', <HelpCircle key="i" aria-hidden />],
  pending: ['info', <Clock key="i" aria-hidden />], pending_second: ['medium', <ShieldAlert key="i" aria-hidden />], queued: ['info', <Clock key="i" aria-hidden />], running: ['info', <Loader2 key="i" aria-hidden />], processing: ['info', <Loader2 key="i" aria-hidden />], resolved: ['info', <Clock key="i" aria-hidden />],
}
export function Status({ s, label }: { s: string; label?: string }) {
  const [tone, icon] = icons[s] ?? ['neutral', null]
  return <Badge tone={tone}>{icon}{label ?? (s === 'pending' ? 'Pending' : word(s))}</Badge>
}

export function Counts({ c }: { c?: { critical: number; high: number; medium: number; low: number } }) {
  if (!c) return <span className="text-muted">Not scanned</span>
  const shown = (['critical', 'high', 'medium', 'low'] as const).filter((k) => c[k] > 0)
  if (!shown.length) return <Badge tone="good"><Check aria-hidden />None</Badge>
  return <span className="flex flex-wrap gap-1">{shown.map((k) => <Badge key={k} tone={k}><span aria-hidden>{c[k]} {k[0].toUpperCase()}</span><span className="sr-only">{plural(c[k], k + ' finding')}</span></Badge>)}</span>
}

/** A moment, relative. The exact time is in the title and for screen readers on hover. */
export function When({ at }: { at?: string }) { return at ? <time dateTime={at} title={utc(at)} className="whitespace-nowrap">{ago(at)}</time> : <span>never</span> }

export function CopyButton({ text, label }: { text: string; label: string }) {
  const toast = useToast()
  return <Button variant="ghost" size="icon" className="size-8" aria-label={label} onClick={async () => { try { await navigator.clipboard.writeText(text); toast('Copied.') } catch { toast('The browser did not allow copying.', true) } }}><Copy /></Button>
}

export function Confirm({ trigger, title, text, action, danger, run }: { trigger: (open: () => void) => ReactNode; title: string; text: ReactNode; action: string; danger?: boolean; run: () => Promise<unknown> }) {
  const [open, set] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>()
  return (
    <>
      {trigger(() => { setError(undefined); set(true) })}
      <Dialog open={open} onOpenChange={(o) => !busy && set(o)} title={title}>
        <div className="space-y-3 text-sm">{text}</div>
        {!!error && <div className="mt-4"><FormError error={error} /></div>}
        <Actions>
          <Button variant="outline" onClick={() => set(false)} disabled={busy}>Cancel</Button>
          <Button variant={danger ? 'danger' : 'primary'} busy={busy} onClick={async () => { setBusy(true); try { await run(); set(false) } catch (e) { setError(e) } finally { setBusy(false) } }}>{action}</Button>
        </Actions>
      </Dialog>
    </>
  )
}

export function Pager({ page, pages, go, total, noun }: { page: number; pages: number; go: (n: number) => void; total: number; noun: string }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
      <span className="text-muted" aria-live="polite">{plural(total, noun)}{pages > 1 && `, page ${page + 1} of ${pages}`}</span>
      {pages > 1 && <div className="flex gap-2"><Button size="sm" variant="outline" disabled={page === 0} onClick={() => go(page - 1)}>Previous</Button><Button size="sm" variant="outline" disabled={page >= pages - 1} onClick={() => go(page + 1)}>Next</Button></div>}
    </div>
  )
}

export function usePage<T>(list: T[], size = 50) {
  const [p, set] = useState(0)
  const pages = Math.max(1, Math.ceil(list.length / size))
  const page = Math.min(p, pages - 1)
  return { rows: list.slice(page * size, (page + 1) * size), page, pages, go: set, total: list.length }
}
