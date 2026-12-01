import { useQuery } from '@tanstack/react-query'
import { CalendarClock, Database, History, TrendingUp } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { Kev, Load, Page, Severity, Status, When } from '@/components/app/common'
import { Trend } from '@/components/app/trend'
import { Badge, Card, CardHead, Empty } from '@/components/ui/surface'
import { api, call } from '@/lib/api'
import { cn } from '@/lib/cn'
import { count, daysUntil, plural } from '@/lib/format'
import { useProject } from '@/lib/session'
import { word } from '@/lib/risk'

function Tile({ to, label, value, hint, alarm }: { to: string; label: string; value: number; hint: ReactNode; alarm?: boolean }) {
  return (
    <Link to={to} className="flex flex-col rounded-xl border bg-card p-4 shadow-card transition-colors hover:border-primary">
      <p className="text-sm text-muted">{label}</p>
      <p className={cn('mt-auto pt-1 text-3xl font-semibold tracking-tight', alarm && value > 0 && 'text-critical')}>{count(value)}</p>
      <p className="mt-1 min-h-8 text-xs text-muted">{hint}</p>
    </Link>
  )
}

export function Dashboard() {
  const { pid, project } = useProject()
  const q = useQuery({ queryKey: ['p', pid, 'dashboard'], refetchInterval: 30_000, queryFn: () => call(api.GET('/projects/{projectId}/dashboard', { params: { path: { projectId: pid } } })) })
  const p = `/p/${pid}`
  return (
    <Page title="Dashboard" hint={project?.destination}>
      <Load q={q}>{(d) => {
        const unproven = d.incomplete + d.untrusted + d.failed
        return <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-6">
            <Tile to={`${p}/images`} label="In the internal registry" value={d.inRegistry} hint="tags" />
            <Tile to={`${p}/images?status=blocked`} label="Blocked" value={d.blocked} alarm hint={unproven ? `and ${count(unproven)} not proven safe` : 'tags'} />
            <Tile to={`${p}/risks?tab=whitelist&status=pending`} label="Pending validation" value={d.pendingValidations} hint="risk entries" />
            <Tile to={`${p}/risks`} label="Known exploited" value={d.kev} alarm hint="KEV vulnerabilities" />
            <Tile to={`${p}/risks`} label="Critical" value={d.critical} alarm hint="findings in current versions" />
            <Tile to={`${p}/risks`} label="High" value={d.high} hint="findings in current versions" />
          </div>
          <div className="grid gap-5 xl:grid-cols-3">
            <Card className="xl:col-span-2"><CardHead title="Critical and High findings" hint="Over all images of this project, as scanned each day" />
              {d.trend.some((x) => x.images) ? <Trend days={d.trend} /> : <Empty icon={<TrendingUp />} title="Nothing was scanned yet">The trend starts with the first image.</Empty>}</Card>
            <Card><CardHead title="Vulnerability databases" /><ul className="divide-y">{d.feeds.map((f) => <li key={f.name} className="flex items-center justify-between gap-3 px-5 py-2.5 text-sm">
              <span className="flex items-center gap-2"><Database className="size-4 text-muted" aria-hidden />{f.name}</span>
              {!f.enabled ? <Badge>Off</Badge> : !f.updatedAt ? <Badge tone="medium">Never fetched</Badge> : <Badge tone={f.stale ? 'critical' : 'good'}>{f.stale && 'Stale, '}<When at={f.updatedAt} /></Badge>}</li>)}</ul></Card>
          </div>
          <div className="grid gap-5 xl:grid-cols-3">
            <Card><CardHead title="Last pulls" />{d.recent.length ? <ul className="divide-y">{d.recent.map((r) => <li key={r.id}><Link to={`${p}/rules/${r.ruleId}`} className="block px-5 py-3 hover:bg-subtle">
              <span className="flex items-center justify-between gap-3"><span className="min-w-0 truncate text-sm font-medium">{r.registry}/{r.repository}</span><Status s={r.status} /></span>
              <span className="text-xs text-muted"><When at={r.createdAt} />, {word(r.trigger).toLowerCase()}{r.items > 0 && `: ${r.pushed} pushed, ${r.blocked} blocked of ${r.items}`}</span></Link></li>)}</ul> : <Empty icon={<History />} title="No runs yet">Create a sync rule, or run one now.</Empty>}</Card>
            <Card><CardHead title="Next pulls" />{d.upcoming.length ? <ul className="divide-y">{d.upcoming.map((r) => <li key={r.ruleId}><Link to={`${p}/rules/${r.ruleId}`} className="flex items-center justify-between gap-3 px-5 py-3 text-sm hover:bg-subtle"><span className="min-w-0 truncate font-medium">{r.registry}/{r.repository}</span><span className="text-muted"><When at={r.at} /></span></Link></li>)}</ul> : <Empty icon={<CalendarClock />} title="Nothing is scheduled" />}</Card>
            <Card><CardHead title="Acceptances expiring" hint="Within 30 days" />{d.expiring.length ? <ul className="divide-y">{d.expiring.slice(0, 8).map((e) => { const n = daysUntil(e.assessment.expiresOn); return <li key={e.id}><Link to={`${p}/risks/${e.id}`} className="block px-5 py-3 hover:bg-subtle">
              <span className="flex items-center justify-between gap-3"><span className="flex min-w-0 items-center gap-2 text-sm font-medium"><span className="truncate">{e.vuln}</span>{e.kev && <Kev />}</span><Severity s={e.severity} /></span>
              <span className="text-xs text-muted">{e.repository}, {n <= 0 ? 'expires today' : `expires in ${plural(n, 'day')}`}</span></Link></li> })}{d.expiring.length > 8 && <li className="px-5 py-3 text-sm text-muted">and {d.expiring.length - 8} more</li>}</ul> : <Empty icon={<CalendarClock />} title="None in the next 30 days" />}</Card>
          </div>
        </>
      }}</Load>
    </Page>
  )
}
