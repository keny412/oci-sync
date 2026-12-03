// SPDX-License-Identifier: Apache-2.0

import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Pencil, Play, Plus, Trash2, Workflow } from 'lucide-react'
import { useEffect } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { Confirm, Load, Page, Status, When } from '@/components/app/common'
import { PipelineDiagram } from '@/components/app/pipeline'
import { Button } from '@/components/ui/button'
import { useToast } from '@/components/ui/overlay'
import { Alert, Badge, Card, CardHead, Empty, Facts, Loading, Mono, Table, Td, Th } from '@/components/ui/surface'
import { api, call, message, type S } from '@/lib/api'
import { plural, shortDigest, utc } from '@/lib/format'
import { word } from '@/lib/risk'
import { useProject } from '@/lib/session'

export function filterWords(f: S['Filter']): string[] {
  const out: string[] = []
  if (f.include?.length) out.push(`include ${f.include.join(' or ')}`)
  if (f.exclude?.length) out.push(`exclude ${f.exclude.join(' or ')}`)
  if (f.semver) out.push(`versions ${f.semver}`)
  if (f.latestN) out.push(`latest ${f.latestN}`)
  if (f.maxAgeDays) out.push(`at most ${plural(f.maxAgeDays, 'day')} old`)
  if (f.architectures?.length) out.push(f.architectures.join(', '))
  if (f.pins?.length) out.push(`${plural(f.pins.length, 'pinned digest')}`)
  return out.length ? out : ['every tag']
}

function useRun(pid: string) {
  const qc = useQueryClient()
  const toast = useToast()
  return async (ruleId: string) => { try { await call(api.POST('/projects/{projectId}/rules/{ruleId}/run', { params: { path: { projectId: pid, ruleId } } })); toast('The run is queued.') } catch (e) { toast(message(e), true) } await qc.invalidateQueries({ queryKey: ['p', pid] }) }
}

const open = (s?: string) => s === 'queued' || s === 'running' || s === 'processing'

export function Rules() {
  const { pid, editRules } = useProject()
  const run = useRun(pid)
  const pipe = useQuery({ queryKey: ['p', pid, 'pipeline'], queryFn: () => call(api.GET('/projects/{projectId}/pipeline', { params: { path: { projectId: pid } } })) })
  const q = useQuery({ queryKey: ['p', pid, 'rules'], refetchInterval: (x) => (x.state.data?.some((r) => open(r.lastRun?.status)) ? 3000 : 30_000), queryFn: () => call(api.GET('/projects/{projectId}/rules', { params: { path: { projectId: pid } } })) })
  const create = <Button asChild><Link to="new"><Plus aria-hidden />New rule</Link></Button>
  return (
    <Page title="Sync rules" hint="What is brought in, and when. Changes apply at once and are recorded." action={editRules && create}>
      <Card className="p-4">{pipe.data ? <PipelineDiagram p={pipe.data} /> : pipe.error ? <Alert tone="error">{message(pipe.error)}</Alert> : <Loading rows={1} />}</Card>
      <Load q={q}>{(list) => !list.length ? <Card><Empty icon={<Workflow />} title="No sync rules yet" action={editRules && create}>A rule selects tags of one image, and says when to bring them in.</Empty></Card> : (
        <ul className="grid gap-4 xl:grid-cols-2">{list.map((r) => <li key={r.id}><Card className="flex h-full flex-col">
          <div className="flex-1 space-y-3 p-5">
            <div className="flex items-start justify-between gap-3"><div className="min-w-0"><h2 className="font-semibold break-all"><Link className="text-primary underline" to={r.id}>{r.spec.repositoryRegex ? <Mono>{r.spec.repository}</Mono> : r.spec.repository}</Link></h2><p className="text-sm text-muted">{r.registryName}</p></div>
              {!r.registryUsable ? <Badge tone="critical">Registry not allowed</Badge> : !r.spec.enabled ? <Badge>Disabled</Badge> : r.lastRun ? <Status s={r.lastRun.status} /> : <Badge tone="info">Never ran</Badge>}</div>
            <ul className="flex flex-wrap gap-1.5">{filterWords(r.spec.filter).map((w) => <li key={w}><Badge className="max-w-full whitespace-normal break-all">{w}</Badge></li>)}</ul>
            <dl className="grid grid-cols-2 gap-3 text-sm"><div><dt className="text-xs text-muted">Schedule</dt><dd>{r.schedule.description} <Mono className="block text-muted">{r.spec.cron}</Mono></dd></div><div><dt className="text-xs text-muted">Next run</dt><dd>{r.nextRunAt ? <When at={r.nextRunAt} /> : 'not scheduled'}</dd><dt className="mt-1 text-xs text-muted">Last run</dt><dd><When at={r.lastRun?.createdAt} /></dd></div></dl>
            {r.lastRun?.message && <p className="text-sm text-high">{r.lastRun.message}</p>}
          </div>
          {editRules && <div className="flex gap-2 border-t px-5 py-3"><Button size="sm" variant="outline" disabled={!r.registryUsable || !r.spec.enabled || open(r.lastRun?.status)} aria-label={`Run ${r.spec.repository} now`} onClick={() => run(r.id)}><Play aria-hidden />Run now</Button><Button size="sm" variant="ghost" asChild><Link to={`${r.id}/edit`} aria-label={`Edit ${r.spec.repository}`}><Pencil aria-hidden />Edit</Link></Button></div>}
        </Card></li>)}</ul>)}</Load>
    </Page>
  )
}

export function RulePage() {
  const { pid, editRules } = useProject()
  const { id = '' } = useParams()
  const go = useNavigate()
  const qc = useQueryClient()
  const toast = useToast()
  const run = useRun(pid)
  const path = { projectId: pid, ruleId: id }
  const q = useQuery({ queryKey: ['p', pid, 'rule', id], queryFn: () => call(api.GET('/projects/{projectId}/rules/{ruleId}', { params: { path } })) })
  const runs = useQuery({ queryKey: ['p', pid, 'rule', id, 'runs'], refetchInterval: (x) => (x.state.data?.some((r) => open(r.status)) ? 2000 : 20_000), queryFn: () => call(api.GET('/projects/{projectId}/rules/{ruleId}/runs', { params: { path } })) })
  const versions = useQuery({ queryKey: ['p', pid, 'rule', id, 'versions'], queryFn: () => call(api.GET('/projects/{projectId}/rules/{ruleId}/versions', { params: { path } })) })
  const last = runs.data?.[0]
  const busy = open(last?.status)
  useEffect(() => { if (last && !busy) void qc.invalidateQueries({ queryKey: ['p', pid, 'images'] }) }, [last, busy, qc, pid])
  return <Load q={q}>{(r) => (
    <Page title={r.spec.repository} hint={r.registryName} action={editRules && <>
      <Button disabled={!r.registryUsable || !r.spec.enabled || busy} onClick={() => run(id)}><Play aria-hidden />Run now</Button>
      <Button variant="outline" asChild><Link to="edit"><Pencil aria-hidden />Edit</Link></Button>
      <Confirm title="Delete this rule?" text={<p>What it brought in stays in the internal registry. Its runs and versions are deleted.</p>} action="Delete" danger trigger={(o) => <Button variant="outline" onClick={o}><Trash2 aria-hidden />Delete</Button>} run={async () => { await call(api.DELETE('/projects/{projectId}/rules/{ruleId}', { params: { path } })); toast('The rule was deleted.'); go(`/p/${pid}/rules`); await qc.invalidateQueries({ queryKey: ['p', pid, 'rules'] }) }} /></>}>
      {!r.registryUsable && <Alert tone="error">The registry is disabled, or this project no longer allows it. The rule cannot run.</Alert>}
      <div className="grid gap-5 xl:grid-cols-2">
        <Card><CardHead title="Rule" action={<Badge tone={r.spec.enabled ? 'good' : 'neutral'}>{r.spec.enabled ? 'Enabled' : 'Disabled'}</Badge>} /><div className="p-5"><Facts items={[['Selects', <span key="f" className="break-all">{filterWords(r.spec.filter).join('; ')}</span>], ['Destination', <Mono key="d" className="break-all">{r.destination}</Mono>], ['Schedule (UTC)', <span key="s">{r.schedule.description} <Mono className="text-muted">{r.spec.cron}</Mono></span>], ['Next runs', r.spec.enabled ? <ul key="n">{r.schedule.nextRuns.map((n) => <li key={n}>{utc(n)}</li>)}</ul> : 'not scheduled']]} /></div></Card>
        <Card><CardHead title="Versions" hint="Every save is kept" /><Load q={versions}>{(vs) => <Table label="Versions" className="max-h-80 overflow-y-auto"><thead><tr><Th>Version</Th><Th>Author</Th><Th>Selects</Th><Th><span className="sr-only">Restore</span></Th></tr></thead><tbody>{vs.map((v) => <tr key={v.version}><Td className="whitespace-nowrap">{v.version}{v.restoredFrom && <span className="block text-xs text-muted">from {v.restoredFrom}</span>}</Td><Td>{v.author}<span className="block text-xs text-muted"><When at={v.createdAt} /></span></Td><Td className="break-all">{v.spec.repository}<span className="block text-xs text-muted">{filterWords(v.spec.filter).join('; ')}, {v.spec.cron}</span></Td>
          <Td>{v.version === r.version ? <Badge tone="good">Current</Badge> : editRules && <Confirm title={`Restore version ${v.version}?`} text={<p>It is saved again, as a new version.</p>} action="Restore" trigger={(o) => <Button size="sm" variant="outline" onClick={o} aria-label={`Restore version ${v.version}`}>Restore</Button>} run={async () => { await call(api.POST('/projects/{projectId}/rules/{ruleId}/versions/{version}/restore', { params: { path: { ...path, version: v.version } } })); toast(`Version ${v.version} was restored.`); await qc.invalidateQueries({ queryKey: ['p', pid] }) }} />}</Td></tr>)}</tbody></Table>}</Load></Card>
      </div>
      <Card><CardHead title="Runs" /><Load q={runs}>{(rs) => !rs.length ? <Empty title="It has not run yet" /> : <ul className="divide-y">{rs.map((x, i) => <RunRow key={x.id} path={path} run={x} start={i === 0} />)}</ul>}</Load></Card>
    </Page>
  )}</Load>
}

function RunRow({ path, run, start }: { path: { projectId: string; ruleId: string }; run: S['Run']; start: boolean }) {
  const { pid } = useProject()
  const q = useQuery({ queryKey: ['p', pid, 'run', run.id], enabled: start, refetchInterval: open(run.status) ? 2000 : false, queryFn: () => call(api.GET('/projects/{projectId}/rules/{ruleId}/runs/{runId}', { params: { path: { ...path, runId: run.id } } })) })
  useEffect(() => { if (start) void q.refetch() }, [run.status]) // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <li><details open={start} onToggle={(e) => { if (e.currentTarget.open && !q.data) void q.refetch() }}>
      <summary className="flex cursor-pointer flex-wrap items-center gap-x-4 gap-y-1 px-5 py-3 text-sm hover:bg-subtle"><Status s={run.status} /><When at={run.createdAt} /><span className="text-muted">{word(run.trigger)}{run.requestedBy && ` by ${run.requestedBy}`}, version {run.ruleVersion}, {plural(run.items ?? 0, 'tag')} of {run.tagsSeen}</span>{run.message && <span className="w-full text-high">{run.message}</span>}</summary>
      <Load q={q} rows={2}>{(d) => !d.items.length ? <p className="px-5 pb-4 text-sm text-muted">No tags were selected.</p> : <Table label="Tags of this run"><thead><tr><Th>Tag</Th><Th>Digest</Th><Th>Result</Th><Th>Details</Th></tr></thead><tbody>{d.items.map((t) => <tr key={t.repository + t.tag}><Td className="break-all"><Link className="text-primary underline" to={`/p/${pid}/images?q=${encodeURIComponent(`${t.repository}:${t.tag}`)}`}>{t.repository}:{t.tag}</Link></Td><Td><Mono>{shortDigest(t.digest)}</Mono></Td><Td><Status s={t.status} /></Td><Td className="text-muted">{t.message}</Td></tr>)}</tbody></Table>}</Load>
    </details></li>
  )
}
