// SPDX-License-Identifier: Apache-2.0

import { useQueries } from '@tanstack/react-query'
import { FolderKanban, TrendingUp } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { Page, Status, When } from '@/components/app/common'
import { Expiring, Feeds, LastPulls, NextPulls, type Of, Tile } from '@/components/app/dashboard'
import { Trend } from '@/components/app/trend'
import { Button } from '@/components/ui/button'
import { Check, Input, Select } from '@/components/ui/form'
import { Alert, Badge, Card, CardHead, Empty, Loading, Skeleton, Table, Td, Th } from '@/components/ui/surface'
import { api, call, type S } from '@/lib/api'
import { cn } from '@/lib/cn'
import { count, plural } from '@/lib/format'
import { type Sum, total, trend } from '@/lib/dashboards'
import { useMe, useProjects } from '@/lib/session'
import { word } from '@/lib/risk'

type D = S['Dashboard']

const orders = { attention: 'Needs attention', name: 'Name', kev: 'Known exploited', critical: 'Critical', blocked: 'Blocked', pendingValidations: 'Pending validation', inRegistry: 'In the registry' } as const
type Order = keyof typeof orders
/** What needs attention first: exploited, then critical, then blocked, then the rest. */
const urgency: Sum[] = ['kev', 'critical', 'blocked', 'high', 'pendingValidations']

type Row = { p: S['Project']; d?: D; error: unknown; refetch: () => unknown }

function sorted(rows: Row[], by: Order): Row[] {
  const keys: Sum[] = by === 'attention' ? urgency : by === 'name' ? [] : [by]
  return [...rows].sort((a, b) => {
    // Projects that have not loaded go last, whatever the order.
    if (by !== 'name' && !a.d !== !b.d) return a.d ? -1 : 1
    for (const k of keys) { const v = (b.d?.[k] ?? 0) - (a.d?.[k] ?? 0); if (v) return v }
    return a.p.displayName.localeCompare(b.p.displayName)
  })
}

function Num({ to, v, alarm, label }: { to: string; v: number; alarm?: boolean; label: string }) {
  return <Link to={to} aria-label={label} className={cn('tabular-nums hover:underline', v === 0 ? 'text-muted' : alarm && 'font-semibold text-critical')}>{count(v)}</Link>
}

export function Overview() {
  const me = useMe()
  const projects = useProjects()
  const [archived, setArchived] = useState(false)
  const [text, setText] = useState('')
  const [by, setBy] = useState<Order>('attention')
  const shown = projects.filter((p) => archived || !p.archived)
  // The same queries as each project's dashboard, so that opening one is instant.
  const qs = useQueries({ queries: shown.map((p) => ({ queryKey: ['p', p.id, 'dashboard'], refetchInterval: 60_000, queryFn: () => call(api.GET('/projects/{projectId}/dashboard', { params: { path: { projectId: p.id } } })) })) })
  const rows: Row[] = shown.map((p, i) => ({ p, d: qs[i]?.data, error: qs[i]?.error, refetch: qs[i]?.refetch }))
  const active = rows.filter((r) => !r.p.archived)
  const loaded = active.filter((r) => r.d)
  const failed = active.filter((r) => !r.d && r.error)
  const waiting = active.length - loaded.length - failed.length
  const ds = loaded.map((r) => r.d!)
  const t = total(ds)
  const unproven = t.incomplete + t.untrusted + t.failed
  const all = <T,>(pick: (d: D) => T[]) => loaded.flatMap((r) => pick(r.d!).map((x): Of<T> => ({ ...x, pid: r.p.id, project: r.p.displayName })))
  const days = trend(ds)
  const role = (p: S['Project']) => {
    const a = me.projects.find((x) => x.projectId === p.id)
    return [a?.role ? word(a.role) : me.platformRoles.map(word).join(', '), a?.riskManager && 'risk manager'].filter(Boolean).join(', ')
  }
  const q = text.trim().toLowerCase()
  const list = sorted(rows.filter((r) => !q || [r.p.displayName, r.p.slug, r.p.destination].some((s) => s.toLowerCase().includes(q))), by)
  const nArchived = projects.filter((p) => p.archived).length

  return (
    <Page title="Overview" hint={`${plural(active.length, 'project')} you can open. Counts are added up over them, so a vulnerability found in two projects counts twice.`}>
      {failed.length > 0 && <Alert tone="error" title={`${plural(failed.length, 'project')} could not be loaded`}>
        <p>{failed.map((r) => r.p.displayName).join(', ')}. The counts below leave {failed.length === 1 ? 'it' : 'them'} out.</p>
        <Button variant="link" className="!text-current" onClick={() => failed.forEach((r) => r.refetch())}>Try again</Button></Alert>}
      {/* Zeros would be a claim: there are none until a project has loaded. */}
      {!loaded.length ? waiting > 0 && <Card><Loading rows={4} /></Card> : <>
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-6">
          <Tile label="In the internal registry" value={t.inRegistry} hint="tags" />
          <Tile label="Blocked" value={t.blocked} alarm hint={unproven ? `and ${count(unproven)} not proven safe` : 'tags'} />
          <Tile label="Pending validation" value={t.pendingValidations} hint="risk entries" />
          <Tile label="Known exploited" value={t.kev} alarm hint="KEV vulnerabilities, per project" />
          <Tile label="Critical" value={t.critical} alarm hint="findings in current versions" />
          <Tile label="High" value={t.high} hint="findings in current versions" />
        </div>
        {waiting > 0 && <p role="status" className="text-sm text-muted">Still loading {plural(waiting, 'project')}…</p>}
      </>}

      <Card>
        <CardHead title="Projects" hint="Select a number to see what it counts." />
        <div className="flex flex-col gap-3 border-b p-4 sm:flex-row sm:items-center">
          {projects.length > 5 && <Input type="search" aria-label="Filter projects" placeholder="Name, slug or destination" value={text} onChange={(e) => setText(e.target.value)} className="sm:max-w-sm" />}
          <Select aria-label="Sort projects by" value={by} onChange={(e) => setBy(e.target.value as Order)} className="sm:w-56">{Object.entries(orders).map(([k, v]) => <option key={k} value={k}>Sort by: {v}</option>)}</Select>
          {nArchived > 0 && <Check label={`Show archived (${nArchived})`} checked={archived} onChange={(e) => setArchived(e.target.checked)} className="sm:ml-auto" />}
        </div>
        {list.length ? <Table label="Projects">
          <thead><tr><Th>Project</Th><Th className="text-right">In registry</Th><Th className="text-right">Blocked</Th><Th className="text-right">Pending</Th><Th className="text-right">KEV</Th><Th className="text-right">Critical</Th><Th className="text-right">High</Th><Th>Last pull</Th></tr></thead>
          <tbody>{list.map(({ p, d, error, refetch }) => {
            const at = `/p/${p.id}`
            const n = p.displayName
            const last = d?.recent[0]
            return <tr key={p.id} className="hover:bg-subtle">
              <Td><Link to={at} className="font-medium hover:underline">{n}</Link>{p.archived && <Badge className="ml-2">Archived</Badge>}
                <span className="block text-xs text-muted">{p.destination}{role(p) && <>, {role(p).toLowerCase()}</>}</span></Td>
              {d ? <>
                <Td className="text-right"><Num to={`${at}/images`} v={d.inRegistry} label={`${count(d.inRegistry)} tags in the registry for ${n}`} /></Td>
                <Td className="text-right"><Num to={`${at}/images?status=blocked`} v={d.blocked} alarm label={`${count(d.blocked)} blocked in ${n}`} /></Td>
                <Td className="text-right"><Num to={`${at}/risks?tab=whitelist&status=pending`} v={d.pendingValidations} label={`${count(d.pendingValidations)} pending validation in ${n}`} /></Td>
                <Td className="text-right"><Num to={`${at}/risks`} v={d.kev} alarm label={`${count(d.kev)} known exploited in ${n}`} /></Td>
                <Td className="text-right"><Num to={`${at}/risks`} v={d.critical} alarm label={`${count(d.critical)} critical in ${n}`} /></Td>
                <Td className="text-right"><Num to={`${at}/risks`} v={d.high} label={`${count(d.high)} high in ${n}`} /></Td>
                <Td>{last ? <span className="flex flex-col items-start gap-1"><Status s={last.status} /><span className="text-xs text-muted"><When at={last.createdAt} /></span></span> : <span className="text-muted">No runs yet</span>}</Td>
              </> : error ? <Td colSpan={7}><span className="text-critical">Could not be loaded.</span> <Button variant="link" size="sm" onClick={() => refetch()}>Try again</Button></Td>
                : <Td colSpan={7}><Skeleton className="h-5 w-full" /><span className="sr-only">Loading…</span></Td>}
            </tr>
          })}</tbody>
        </Table> : <Empty icon={<FolderKanban />} title="No project matches" />}
      </Card>

      {loaded.length > 0 && <>
        <div className="grid gap-5 xl:grid-cols-3">
          <Card className="xl:col-span-2"><CardHead title="Critical and High findings" hint="Over all images of your projects, as scanned each day" />
            {days.some((x) => x.images) ? <Trend days={days} /> : <Empty icon={<TrendingUp />} title="Nothing was scanned yet">The trend starts with the first image.</Empty>}</Card>
          <Feeds feeds={ds[0].feeds} />
        </div>
        <div className="grid gap-5 xl:grid-cols-3">
          <LastPulls limit={8} runs={all((d) => d.recent).sort((a, b) => b.createdAt.localeCompare(a.createdAt))} />
          <NextPulls limit={8} runs={all((d) => d.upcoming).sort((a, b) => a.at.localeCompare(b.at))} />
          <Expiring entries={all((d) => d.expiring).sort((a, b) => a.assessment.expiresOn.localeCompare(b.assessment.expiresOn))} />
        </div>
      </>}
    </Page>
  )
}
