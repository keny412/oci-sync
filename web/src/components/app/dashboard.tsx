// SPDX-License-Identifier: Apache-2.0

import { CalendarClock, Database, History } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { Kev, Severity, Status, When } from '@/components/app/common'
import { Badge, Card, CardHead, Empty } from '@/components/ui/surface'
import type { S } from '@/lib/api'
import { cn } from '@/lib/cn'
import { count, daysUntil, plural } from '@/lib/format'
import { word } from '@/lib/risk'

/** An item of a project's dashboard, with the project it belongs to. The name is shown only where several projects are. */
export type Of<T> = T & { pid: string; project?: string }

export function Tile({ to, label, value, hint, alarm }: { to?: string; label: string; value: number; hint: ReactNode; alarm?: boolean }) {
  const body = <>
    <p className="text-sm text-muted">{label}</p>
    <p className={cn('mt-auto pt-1 text-3xl font-semibold tracking-tight', alarm && value > 0 && 'text-critical')}>{count(value)}</p>
    <p className="mt-1 min-h-8 text-xs text-muted">{hint}</p>
  </>
  const box = 'flex flex-col rounded-xl border bg-card p-4 shadow-card'
  return to ? <Link to={to} className={cn(box, 'transition-colors hover:border-primary')}>{body}</Link> : <div className={box}>{body}</div>
}

function More({ n }: { n: number }) { return n > 0 ? <li className="px-5 py-3 text-sm text-muted">and {n} more</li> : null }

export function Feeds({ feeds }: { feeds: S['FeedAge'][] }) {
  return <Card><CardHead title="Vulnerability databases" /><ul className="divide-y">{feeds.map((f) => <li key={f.name} className="flex items-center justify-between gap-3 px-5 py-2.5 text-sm">
    <span className="flex items-center gap-2"><Database className="size-4 text-muted" aria-hidden />{f.name}</span>
    {!f.enabled ? <Badge>Off</Badge> : !f.updatedAt ? <Badge tone="medium">Never fetched</Badge> : <Badge tone={f.stale ? 'critical' : 'good'}>{f.stale && 'Stale, '}<When at={f.updatedAt} /></Badge>}</li>)}</ul></Card>
}

export function LastPulls({ runs, limit = Infinity }: { runs: Of<S['RecentRun']>[]; limit?: number }) {
  return <Card><CardHead title="Last pulls" />{runs.length ? <ul className="divide-y">{runs.slice(0, limit).map((r) => <li key={r.id}><Link to={`/p/${r.pid}/rules/${r.ruleId}`} className="block px-5 py-3 hover:bg-subtle">
    <span className="flex items-center justify-between gap-3"><span className="min-w-0 truncate text-sm font-medium">{r.registry}/{r.repository}</span><Status s={r.status} /></span>
    <span className="text-xs text-muted">{r.project && <>{r.project}, </>}<When at={r.createdAt} />, {word(r.trigger).toLowerCase()}{r.items > 0 && `: ${r.pushed} pushed, ${r.blocked} blocked of ${r.items}`}</span></Link></li>)}<More n={runs.length - limit} /></ul>
    : <Empty icon={<History />} title="No runs yet">Create a sync rule, or run one now.</Empty>}</Card>
}

export function NextPulls({ runs, limit = Infinity }: { runs: Of<S['UpcomingRun']>[]; limit?: number }) {
  return <Card><CardHead title="Next pulls" />{runs.length ? <ul className="divide-y">{runs.slice(0, limit).map((r) => <li key={r.ruleId}><Link to={`/p/${r.pid}/rules/${r.ruleId}`} className="flex items-center justify-between gap-3 px-5 py-3 text-sm hover:bg-subtle">
    <span className="min-w-0"><span className="block truncate font-medium">{r.registry}/{r.repository}</span>{r.project && <span className="block truncate text-xs text-muted">{r.project}</span>}</span><span className="text-muted"><When at={r.at} /></span></Link></li>)}<More n={runs.length - limit} /></ul>
    : <Empty icon={<CalendarClock />} title="Nothing is scheduled" />}</Card>
}

export function Expiring({ entries, limit = 8 }: { entries: Of<S['RiskEntry']>[]; limit?: number }) {
  return <Card><CardHead title="Acceptances expiring" hint="Within 30 days" />{entries.length ? <ul className="divide-y">{entries.slice(0, limit).map((e) => { const n = daysUntil(e.assessment.expiresOn); return <li key={e.id}><Link to={`/p/${e.pid}/risks/${e.id}`} className="block px-5 py-3 hover:bg-subtle">
    <span className="flex items-center justify-between gap-3"><span className="flex min-w-0 items-center gap-2 text-sm font-medium"><span className="truncate">{e.vuln}</span>{e.kev && <Kev />}</span><Severity s={e.severity} /></span>
    <span className="text-xs text-muted">{e.project && <>{e.project}, </>}{e.repository}, {n <= 0 ? 'expires today' : `expires in ${plural(n, 'day')}`}</span></Link></li> })}<More n={entries.length - limit} /></ul>
    : <Empty icon={<CalendarClock />} title="None in the next 30 days" />}</Card>
}
