// SPDX-License-Identifier: Apache-2.0

import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, Inbox, ShieldCheck } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router'
import { AssessMany } from '@/components/app/assess-many'
import { AssessmentForm, Matrix } from '@/components/app/assessment'
import { Confirm, Kev, Load, Page, Pager, Severity, Status, usePage, When } from '@/components/app/common'
import { BulkDecision, DecisionDialog } from '@/components/app/decision'
import { Pick, PickAll, useSelection } from '@/components/app/select'
import { Button } from '@/components/ui/button'
import { Input, Select } from '@/components/ui/form'
import { Dialog, Menu, MenuContent, MenuItem, MenuTrigger, Tab, TabList, TabPanel, Tabs, useToast } from '@/components/ui/overlay'
import { Badge, Card, CardHead, Empty, Facts, Table, Td, Th } from '@/components/ui/surface'
import { api, call, type S } from '@/lib/api'
import { inboxKey } from '@/lib/bulk'
import { daysUntil, plural } from '@/lib/format'
import { word } from '@/lib/risk'
import { useMe, useProject } from '@/lib/session'

const usePipeline = (pid: string) => useQuery({ queryKey: ['p', pid, 'pipeline'], queryFn: () => call(api.GET('/projects/{projectId}/pipeline', { params: { path: { projectId: pid } } })) })

export function Risks() {
  const { pid, project } = useProject()
  const [params, set] = useSearchParams()
  const tab = params.get('tab') === 'whitelist' ? 'whitelist' : 'inbox'
  const list = useQuery({ queryKey: ['p', pid, 'risks'], queryFn: () => call(api.GET('/projects/{projectId}/risks', { params: { path: { projectId: pid } } })) })
  const c = list.data?.counters
  return (
    <Page title="Risk whitelist" hint="An image is pushed only if every Critical and High finding has a validated, unexpired entry here."
      action={<Menu><MenuTrigger asChild><Button variant="outline"><Download aria-hidden />Export register</Button></MenuTrigger><MenuContent label="Export register">
        {(['csv', 'pdf'] as const).map((f) => <MenuItem key={f} asChild><a href={`/api/v1/projects/${pid}/risk-register.${f}`} download={`risk-register-${project?.slug}.${f}`}>{f.toUpperCase()}</a></MenuItem>)}</MenuContent></Menu>}>
      <dl className="grid grid-cols-2 gap-3 lg:grid-cols-4">{([['Pending validation', c?.pending], ['Validated', c?.validated], ['Expiring within 30 days', c?.expiring], ['Expired or rejected', c?.expiredOrRejected]] as const).map(([k, v]) =>
        <div key={k} className="flex flex-col-reverse rounded-xl border bg-card px-4 py-3 shadow-card"><dt className="text-sm text-muted">{k}</dt><dd className="text-2xl font-semibold">{v ?? '–'}</dd></div>)}</dl>
      <Tabs value={tab} onValueChange={(t) => set({ tab: t })}>
        <TabList label="Risk whitelist"><Tab value="inbox">New risks</Tab><Tab value="whitelist">Whitelist</Tab></TabList>
        <TabPanel value="inbox"><RiskInbox /></TabPanel>
        <TabPanel value="whitelist"><Card><Load q={list}>{(d) => <Whitelist entries={d.entries} start={params.get('status') ?? ''} />}</Load></Card></TabPanel>
      </Tabs>
    </Page>
  )
}

function RiskInbox() {
  const { pid, contribute, project } = useProject()
  const qc = useQueryClient()
  const toast = useToast()
  const q = useQuery({ queryKey: ['p', pid, 'inbox'], queryFn: () => call(api.GET('/projects/{projectId}/risks/inbox', { params: { path: { projectId: pid } } })) })
  const pipe = usePipeline(pid)
  const [item, setItem] = useState<S['InboxItem'] | null>(null)
  const [text, setText] = useState('')
  const [sev, setSev] = useState('')
  const rows = useMemo(() => {
    const t = text.toLowerCase()
    return (q.data ?? []).filter((x) => (!sev || (sev === 'kev' ? x.kev : sev === 'fix' ? !!x.fixed : x.severity === sev)) && (!t || `${x.vuln} ${x.package} ${x.registry}/${x.repository} ${x.title ?? ''}`.toLowerCase().includes(t)))
  }, [q.data, text, sev])
  const pg = usePage(rows)
  const can = contribute && !project?.archived
  const sel = useSelection(rows, inboxKey, () => can)
  const [many, setMany] = useState(false)
  return (
    <Card>
      <Load q={q}>{(all) => !all.length ? <Empty icon={<Inbox />} title="No new risks">Every Critical and High finding in the current versions has a valid entry.</Empty> : <>
        <div className="flex flex-col gap-3 border-b p-4 sm:flex-row"><Input type="search" aria-label="Filter by CVE, package or image" placeholder="CVE, package or image" value={text} onChange={(e) => { setText(e.target.value); pg.go(0) }} className="sm:max-w-sm" />
          <Select aria-label="Filter by kind" value={sev} onChange={(e) => { setSev(e.target.value); pg.go(0) }} className="sm:w-52"><option value="">All findings</option><option value="critical">Critical</option><option value="high">High</option><option value="kev">Known exploited</option><option value="fix">With a fix</option></Select>
          {sel.list.length > 0 && <Button className="sm:ml-auto" onClick={() => setMany(true)}>Assess {sel.list.length} selected</Button>}</div>
        {!rows.length ? <Empty title="No finding matches this filter" /> : <Table label="New risks"><thead><tr>{can && <Th><PickAll s={sel} noun="finding" /></Th>}<Th>Vulnerability</Th><Th>Image</Th><Th>Package</Th><Th>Fixed in</Th><Th>Why</Th><Th><span className="sr-only">Action</span></Th></tr></thead>
          <tbody>{pg.rows.map((x) => <tr key={inboxKey(x)}>
            {can && <Td><Pick s={sel} x={x} label={`${x.vuln} in ${x.package}, ${x.registry}/${x.repository}`} /></Td>}
            <Td><span className="flex flex-wrap items-center gap-1.5"><span className="font-medium">{x.vuln}</span><Severity s={x.severity} rated={x.rated} />{x.kev && <Kev />}</span>{x.title && <span className="mt-1 line-clamp-2 max-w-md text-muted">{x.title}</span>}<span className="text-xs text-muted">{x.epss !== undefined && `EPSS ${(x.epss * 100).toFixed(1)}%, `}reported by {x.sources.join(', ')}</span></Td>
            <Td className="min-w-44"><span className="wrap-anywhere">{x.registry}/{x.repository}</span><span className="block text-xs text-muted">{x.places.slice(0, 2).map((p, n) => <span key={p.imageId + p.tag}>{n > 0 && ', '}<Link className="text-primary underline" to={`/p/${pid}/images/${p.imageId}`}>{p.tag}</Link> {p.platform}</span>)}{x.places.length > 2 && ` and ${x.places.length - 2} more`}</span></Td>
            <Td><span className="font-medium">{x.package}</span> <span className="block text-xs text-muted">{x.version}, {x.family}</span></Td>
            <Td>{x.fixed ?? <span className="text-muted">No fix</span>}</Td>
            <Td><Badge tone={x.why === 'new' ? 'info' : 'high'}>{word(x.why)}</Badge></Td>
            <Td className="text-right">{can && <Button size="sm" variant="outline" aria-label={`Assess ${x.vuln} in ${x.package}`} onClick={() => setItem(x)}>Assess</Button>}</Td></tr>)}</tbody></Table>}
        <Pager {...pg} noun="finding" />
      </>}</Load>
      {many && <AssessMany items={sel.list} close={(done) => { setMany(false); if (done) sel.clear() }} />}
      <Dialog open={!!item} onOpenChange={(o) => !o && setItem(null)} wide title={`Assess ${item?.vuln ?? ''}`} description="A risk manager decides on your request.">
        {item && <Load q={pipe}>{({ policy }) => <AssessmentForm policy={policy} start={item.suggested} action="Submit for validation" cancel={() => setItem(null)} subject={{ ...item, where: `${item.registry}/${item.repository}` }}
          submit={async (assessment) => {
            const { registryId, repository, vuln, family, version } = item
            await call(api.POST('/projects/{projectId}/risks', { params: { path: { projectId: pid } }, body: { registryId, repository, vuln, family, package: item.package, version, assessment } }))
            toast(`${vuln} now waits for validation.`); setItem(null); await qc.invalidateQueries({ queryKey: ['p', pid] })
          }} />}</Load>}
      </Dialog>
    </Card>
  )
}

function Whitelist({ entries, start }: { entries: S['RiskEntry'][]; start: string }) {
  const { pid, riskManager, project } = useProject()
  const me = useMe()
  const [text, setText] = useState('')
  const [st, setSt] = useState(start)
  const [act, setAct] = useState<{ e: S['RiskEntry']; a: 'validate' | 'reject' } | null>(null)
  const rows = useMemo(() => {
    const t = text.toLowerCase()
    return entries.filter((e) => (!st || (st === 'pending' ? e.status.startsWith('pending') : e.status === st)) && (!t || `${e.vuln} ${e.package} ${e.registry}/${e.repository} ${e.requester}`.toLowerCase().includes(t)))
  }, [entries, text, st])
  const pg = usePage(rows)
  // The server decides; it refuses a manager's own request, and a second validation by the same one. They may still reject what they validated.
  const waits = (e: S['RiskEntry']) => riskManager && !project?.archived && e.requester !== me.username && (e.status.startsWith('pending') || e.needsSecond)
  const sel = useSelection(rows, (e) => e.id, waits)
  const toValidate = sel.list.filter((e) => !e.validators.includes(me.username))
  const [bulk, setBulk] = useState<'validate' | 'reject' | null>(null)
  if (!entries.length) return <Empty icon={<ShieldCheck />} title="The whitelist is empty">Assess a finding in New risks to request the first acceptance.</Empty>
  return <>
    <div className="flex flex-col gap-3 border-b p-4 sm:flex-row"><Input type="search" aria-label="Filter by CVE, package, image or requester" placeholder="CVE, package, image or requester" value={text} onChange={(e) => { setText(e.target.value); pg.go(0) }} className="sm:max-w-sm" />
      <Select aria-label="Filter by status" value={st} onChange={(e) => { setSt(e.target.value); pg.go(0) }} className="sm:w-56"><option value="">All statuses</option>{['pending', 'validated', 'rejected', 'expired', 'superseded', 'withdrawn'].map((s) => <option key={s} value={s}>{word(s)}</option>)}</Select>
      {sel.list.length > 0 && <div className="flex flex-wrap gap-2 sm:ml-auto">{toValidate.length > 0 && <Button onClick={() => setBulk('validate')}>Validate {toValidate.length} selected</Button>}<Button variant="outline" onClick={() => setBulk('reject')}>Reject {sel.list.length} selected</Button></div>}</div>
    {!rows.length ? <Empty title="No entry matches this filter" /> : <Table label="Whitelist"><thead><tr>{riskManager && <Th><PickAll s={sel} noun="request" /></Th>}<Th>Vulnerability</Th><Th>Image</Th><Th>Assessment</Th><Th>Requested by</Th><Th>Expires</Th><Th>Status</Th><Th><span className="sr-only">Actions</span></Th></tr></thead>
      <tbody>{pg.rows.map((e) => {
        const n = daysUntil(e.assessment.expiresOn)
        // The server decides; it refuses a manager's own request.
        const decide = riskManager && e.requester !== me.username
        return <tr key={e.id}>
          {riskManager && <Td><Pick s={sel} x={e} label={`${e.vuln} in ${e.package}, ${e.registry}/${e.repository}`} /></Td>}
          <Td><span className="flex flex-wrap items-center gap-1.5"><Link className="font-medium text-primary underline" to={`/p/${pid}/risks/${e.id}`}>{e.vuln}</Link><Severity s={e.severity} />{e.kev && <Kev />}</span><span className="mt-1 line-clamp-2 max-w-sm text-muted">{e.assessment.justification}</span></Td>
          <Td className="min-w-44 wrap-anywhere">{e.registry}/{e.repository}<span className="block text-xs text-muted">{e.package} {e.version}</span></Td>
          <Td><Severity s={e.level} /><span className="mt-1 block text-xs whitespace-nowrap text-muted">{e.assessment.likelihood} × {e.assessment.impact} = {e.score}, {word(e.assessment.exposure)}{e.byManager && ', adjusted'}</span></Td>
          <Td>{e.requester}</Td>
          <Td className="whitespace-nowrap">{e.assessment.expiresOn}{e.status === 'validated' && n <= 30 && <Badge tone="high" className="ml-1">{n <= 0 ? 'today' : plural(n, 'day')}</Badge>}</Td>
          <Td><Status s={e.status} label={word(e.status)} /></Td>
          <Td className="text-right whitespace-nowrap">{decide && (e.status.startsWith('pending') || e.needsSecond) && <span className="inline-flex gap-2"><Button size="sm" aria-label={`Validate ${e.vuln} in ${e.package}`} disabled={e.validators.includes(me.username)} onClick={() => setAct({ e, a: 'validate' })}>Validate</Button><Button size="sm" variant="outline" aria-label={`Reject ${e.vuln} in ${e.package}`} onClick={() => setAct({ e, a: 'reject' })}>Reject</Button></span>}</Td></tr>
      })}</tbody></Table>}
    <Pager {...pg} noun="risk" />
    {act && <DecisionDialog entry={act.e} action={act.a} close={() => setAct(null)} />}
    {bulk && <BulkDecision entries={bulk === 'validate' ? toValidate : sel.list} action={bulk} close={(done) => { setBulk(null); if (done) sel.clear() }} />}
  </>
}

export function RiskPage() {
  const { pid, contribute, owner, riskManager } = useProject()
  const { rid = '' } = useParams()
  const me = useMe()
  const go = useNavigate()
  const qc = useQueryClient()
  const toast = useToast()
  const [act, setAct] = useState<'validate' | 'reject' | null>(null)
  const [renew, setRenew] = useState(false)
  const path = { projectId: pid, riskId: rid }
  const q = useQuery({ queryKey: ['p', pid, 'risk', rid], queryFn: () => call(api.GET('/projects/{projectId}/risks/{riskId}', { params: { path } })) })
  const pipe = usePipeline(pid)
  return <Load q={q}>{({ entry: e, assessments, decisions }) => {
    const pending = e.status.startsWith('pending')
    const decide = riskManager && e.requester !== me.username
    return (
      <Page title={e.vuln} hint={`${e.registry}/${e.repository}, ${e.package} ${e.version}`} action={<>
        {contribute && (e.status === 'validated' || e.status === 'expired') && <Button variant="outline" onClick={() => setRenew(true)}>Renew</Button>}
        {pending && (e.requester === me.username || owner) && <Confirm title="Withdraw this request?" text="The finding goes back to New risks." action="Withdraw" danger trigger={(o) => <Button variant="outline" onClick={o}>Withdraw</Button>} run={async () => { await call(api.POST('/projects/{projectId}/risks/{riskId}/withdraw', { params: { path } })); toast('The request was withdrawn.'); await qc.invalidateQueries({ queryKey: ['p', pid] }) }} />}
        {decide && (pending || e.needsSecond) && <Button disabled={e.validators.includes(me.username)} onClick={() => setAct('validate')}>Validate</Button>}
        {decide && (pending || e.status === 'validated') && <Button variant="danger" onClick={() => setAct('reject')}>{pending ? 'Reject' : 'Revoke'}</Button>}</>}>
        <div className="grid gap-5 xl:grid-cols-3">
          <Card className="xl:col-span-2"><CardHead title="Entry" action={<Status s={e.status} label={word(e.status)} />} /><div className="space-y-6 p-5">
            <Facts items={[['Severity', <span key="s" className="flex gap-1"><Severity s={e.severity} />{e.kev && <Kev />}</span>], ['Residual risk', <span key="r"><Severity s={e.level} /> {e.assessment.likelihood} × {e.assessment.impact} = {e.score}</span>], ['Exposure', word(e.assessment.exposure)], ['Treatment', word(e.assessment.treatment)],
              ['Requested by', e.requester], ['Expires on', e.assessment.expiresOn], ['Fixed in', e.fixed || 'No fix available'], ['Validated by', e.validators.join(', ') || 'nobody yet'], ['Mitigations', e.assessment.mitigations || 'None given'], ['Justification', e.assessment.justification]]} />
            {e.renews && <p className="text-sm">Renews <Link className="text-primary underline" to={`/p/${pid}/risks/${e.renews}`}>an earlier entry</Link>.</p>}</div></Card>
          <Card><CardHead title="Matrix" /><div className="p-5">{pipe.data && <Matrix l={e.assessment.likelihood} i={e.assessment.impact} policy={pipe.data.policy} />}</div></Card>
        </div>
        <div className="grid gap-5 xl:grid-cols-2">
          <Card><CardHead title="Decisions" /><ol className="divide-y">{decisions.map((d, i) => <li key={i} className="px-5 py-3 text-sm"><p><strong>{d.actor}</strong> {word(d.action).toLowerCase()} <span className="text-muted"><When at={d.createdAt} /></span></p>{d.comment && <p className="mt-1 break-words text-muted">{d.comment}</p>}</li>)}</ol></Card>
          <Card><CardHead title="Assessment versions" hint="The requester's and the risk manager's are both kept" /><Table label="Assessment versions"><thead><tr><Th>Version</Th><Th>Author</Th><Th>L × I</Th><Th>Level</Th><Th>When</Th></tr></thead>
            <tbody>{assessments.map((v) => <tr key={v.version}><Td>{v.version}</Td><Td>{v.author}{v.byManager && <Badge className="ml-1">Risk manager</Badge>}</Td><Td className="whitespace-nowrap">{v.assessment.likelihood} × {v.assessment.impact} = {v.score}</Td><Td><Severity s={v.level} /></Td><Td><When at={v.createdAt} /></Td></tr>)}</tbody></Table></Card>
        </div>
        {act && <DecisionDialog entry={e} action={act} close={() => setAct(null)} />}
        <Dialog open={renew} onOpenChange={setRenew} wide title={`Renew ${e.vuln}`} description="The current entry stays valid until it expires or the new one is validated.">
          {pipe.data && <AssessmentForm policy={pipe.data.policy} start={{ ...e.assessment, justification: '' }} action="Submit for validation" cancel={() => setRenew(false)} subject={{ ...e, where: `${e.registry}/${e.repository}` }}
            submit={async (body) => { const r = await call(api.POST('/projects/{projectId}/risks/{riskId}/renew', { params: { path }, body })); toast('The renewal waits for validation.'); await qc.invalidateQueries({ queryKey: ['p', pid] }); setRenew(false); go(`/p/${pid}/risks/${r.riskId}`) }} />}
        </Dialog>
      </Page>
    )
  }}</Load>
}
