// SPDX-License-Identifier: Apache-2.0

import { queryOptions, useQueries, useQuery } from '@tanstack/react-query'
import { Boxes, ChevronDown, ChevronRight, Download, FileSearch } from 'lucide-react'
import { Fragment, useId, useMemo, useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import { CopyButton, Counts, Failure, Kev, Load, Page, Pager, Severity, Status, usePage, When } from '@/components/app/common'
import { AssessMany } from '@/components/app/assess-many'
import { AssessmentForm } from '@/components/app/assessment'
import { Pick, PickAll, useSelection } from '@/components/app/select'
import { Button } from '@/components/ui/button'
import { Input, Select } from '@/components/ui/form'
import { Dialog, Menu, MenuContent, MenuItem, MenuTrigger, Tab, TabList, TabPanel, Tabs, useToast } from '@/components/ui/overlay'
import { Alert, Badge, Card, CardHead, Empty, Facts, Loading, Mono, Table, Td, Th } from '@/components/ui/surface'
import { useQueryClient } from '@tanstack/react-query'
import { api, call, type S } from '@/lib/api'
import { bytes, plural, shortDigest } from '@/lib/format'
import { blocks as isBlocking, groupImages, type ImageGroup, mergeFindings, worstCounts } from '@/lib/images'
import { word } from '@/lib/risk'
import { useProject } from '@/lib/session'

const useImages = (pid: string) => useQuery({ queryKey: ['p', pid, 'images'], queryFn: () => call(api.GET('/projects/{projectId}/images', { params: { path: { projectId: pid } } })) })

const imageQuery = (pid: string, iid: string) => queryOptions({ queryKey: ['p', pid, 'image', iid], queryFn: () => call(api.GET('/projects/{projectId}/images/{imageId}', { params: { path: { projectId: pid, imageId: iid } } })) })

const PlatformName = ({ p }: { p: string }) => p === 'chart' ? <Badge>Helm chart</Badge> : <>{p}</>

export function Images() {
  const { pid } = useProject()
  const [params, set] = useSearchParams()
  const q = useImages(pid)
  const text = params.get('q') ?? '', st = params.get('status') ?? ''
  const put = (k: string, v: string) => set((p) => { if (v) p.set(k, v); else p.delete(k); return p }, { replace: true })
  const groups = useMemo(() => groupImages(q.data ?? []), [q.data])
  // An image is shown with all its platforms when one of them matches.
  const rows = useMemo(() => groups.filter((g) => g.platforms.some((i) => (!st || i.status === st) && (!text || `${g.name} ${i.platform} ${i.digest} ${i.tagDigest}`.toLowerCase().includes(text.toLowerCase())))), [groups, text, st])
  const pg = usePage(rows)
  return (
    <Page title="Images" hint="The newest state of every tag that the sync rules select. Expand an image to see its platforms and vulnerabilities.">
      <Card><Load q={q}>{(all) => !all.length ? <Empty icon={<Boxes />} title="No images yet">They appear here when a sync rule has run.</Empty> : <>
        <div className="flex flex-col gap-3 border-b p-4 sm:flex-row"><Input type="search" aria-label="Filter by name, tag or digest" placeholder="Name, tag, platform or digest" value={text} onChange={(e) => { put('q', e.target.value); pg.go(0) }} className="sm:max-w-sm" />
          <Select aria-label="Filter by status" value={st} onChange={(e) => { put('status', e.target.value); pg.go(0) }} className="sm:w-48"><option value="">All statuses</option>{['pushed', 'blocked', 'incomplete', 'untrusted', 'failed', 'pending'].map((s) => <option key={s} value={s}>{word(s)}</option>)}</Select></div>
        {!rows.length ? <Empty title="No image matches this filter" /> : <Table label="Images"><thead><tr><Th><span className="sr-only">Expand</span></Th><Th>Image</Th><Th>Platforms</Th><Th>Findings</Th><Th>Status</Th><Th>Size</Th><Th>Cache</Th><Th>Scanned</Th></tr></thead>
          <tbody>{pg.rows.map((g) => <GroupRow key={g.key} g={g} />)}</tbody></Table>}
        <Pager {...pg} noun="image" /></>}</Load></Card>
    </Page>
  )
}

/** One tag. It expands to its platforms and to the vulnerabilities of all of them. */
export function GroupRow({ g, start = false }: { g: ImageGroup; start?: boolean }) {
  const { pid } = useProject()
  const [open, set] = useState(start)
  const id = useId()
  const n = g.platforms.length
  const unscanned = g.platforms.filter((i) => !i.counts).length, cached = g.platforms.filter((i) => i.cached).length
  const statuses = [...new Set(g.platforms.map((i) => i.status))]
  const note = g.platforms.find((i) => i.message && i.status !== 'pushed')?.message
  const oldest = g.platforms.flatMap((i) => i.scannedAt ?? []).sort()[0]
  return <Fragment>
    <tr>
      <Td className="w-12 pr-0"><Button variant="ghost" size="icon" className="size-8" aria-expanded={open} aria-controls={open ? id : undefined} aria-label={`Platforms and ${g.chart ? 'misconfigurations' : 'vulnerabilities'} of ${g.name}, ${shortDigest(g.tagDigest)}`} onClick={() => set(!open)}>{open ? <ChevronDown aria-hidden /> : <ChevronRight aria-hidden />}</Button></Td>
      <Td className="min-w-44"><Link className="font-medium wrap-anywhere text-primary underline" to={`/p/${pid}/images/${g.platforms[0].id}`}>{g.name}</Link><Mono className="block text-muted">{shortDigest(g.tagDigest)}</Mono></Td>
      <Td className="whitespace-nowrap">{n === 1 ? <PlatformName p={g.platforms[0].platform} /> : <span title={g.platforms.map((i) => i.platform).join(', ')}>{plural(n, 'platform')}</span>}</Td>
      <Td><Counts c={worstCounts(g.platforms)} />{n > 1 && unscanned < n && <span className="mt-1 block text-xs text-muted">highest of any platform{unscanned > 0 && `, ${unscanned} not scanned`}</span>}</Td>
      <Td><span className="flex flex-wrap gap-1">{statuses.map((s) => <Status key={s} s={s} />)}</span>{note && <span className="mt-1 line-clamp-2 max-w-xs text-xs text-muted">{note}</span>}</Td>
      <Td className="whitespace-nowrap">{bytes(g.platforms.reduce((sum, i) => sum + i.size, 0))}</Td>
      <Td>{!cached ? <span className="text-muted">No</span> : <Badge tone="info">{cached === n ? 'Cached' : `${cached} of ${n}`}</Badge>}</Td>
      <Td><When at={oldest} /></Td>
    </tr>
    {open && <tr id={id}><td colSpan={8} className="border-b bg-subtle p-4"><GroupDetail g={g} /></td></tr>}
  </Fragment>
}

function GroupDetail({ g }: { g: ImageGroup }) {
  const { pid } = useProject()
  const label = `${g.name}, ${shortDigest(g.tagDigest)}`
  const qs = useQueries({ queries: g.platforms.map((i) => imageQuery(pid, i.id)) })
  const failed = qs.filter((q) => q.error && !q.data)
  const details = qs.flatMap((q) => q.data ?? [])
  const ready = details.length === g.platforms.length
  const stamp = qs.map((q) => q.dataUpdatedAt).join() // one value, because the number of dependencies must not change
  const merged = useMemo(() => ready ? mergeFindings(details.map((d) => ({ platform: d.platform, findings: d.findings }))) : [], [ready, stamp])
  const gaps = details.filter((d) => !d.scannedAt || !d.complete)
  return <div className="space-y-4">
    {!g.chart && <section className="rounded-lg border bg-card"><h2 className="border-b px-4 py-3 font-semibold">Platforms</h2>
      <Table label={`Platforms of ${label}`}><thead><tr><Th>Platform</Th><Th>Digest</Th><Th>Findings</Th><Th>Status</Th><Th>Size</Th><Th>Cache</Th><Th>Scanned</Th></tr></thead>
        <tbody>{g.platforms.map((i) => <tr key={i.id}><Td className="whitespace-nowrap"><Link className="font-medium text-primary underline" to={`/p/${pid}/images/${i.id}`}>{i.platform}</Link></Td><Td><Mono className="text-muted">{shortDigest(i.digest)}</Mono></Td><Td><Counts c={i.counts} /></Td><Td><Status s={i.status} /></Td><Td className="whitespace-nowrap">{bytes(i.size)}</Td><Td>{i.cached ? <Badge tone="info">Cached</Badge> : <span className="text-muted">No</span>}</Td><Td><When at={i.scannedAt} /></Td></tr>)}</tbody></Table></section>}
    <section className="rounded-lg border bg-card"><h2 className="border-b px-4 py-3 font-semibold">{g.chart ? 'Misconfigurations' : 'Vulnerabilities'}{ready && !g.chart && ` (${merged.length})`}</h2><div className="p-4">
      {failed.length > 0 ? <Failure error={failed[0].error} retry={() => failed.forEach((q) => void q.refetch())} /> : !ready ? <Loading rows={3} /> : <>
        {/* A platform without a complete scan must not look like one without vulnerabilities. */}
        {gaps.length > 0 && <Alert tone="warn" className="mb-4" title="This list may be incomplete"><ul className="list-disc pl-5">{gaps.map((d) => <li key={d.id}>{d.platform}: {d.scannedAt ? d.reasons.join('; ') || 'the scan is incomplete' : 'not scanned yet'}</li>)}</ul></Alert>}
        {g.chart ? details.map((d) => <Fragment key={d.id}>{d.unchecked && <Alert tone="warn" className="mb-4">{d.unchecked}</Alert>}<Misconfigurations list={d.misconfigurations} label={`Misconfigurations of ${label}`} /></Fragment>)
          : <Findings findings={merged} repository={g.platforms[0].repository} registry={g.platforms[0].registry} scanned={!gaps.some((d) => !d.scannedAt)} of={new Set(g.platforms.map((i) => i.platform)).size} label={`Vulnerabilities of ${label}`} size={20} />}
      </>}
    </div></section>
  </div>
}

export function ImagePage() {
  const { pid } = useProject()
  const { iid = '' } = useParams()
  const list = useImages(pid)
  const q = useQuery(imageQuery(pid, iid))
  return <Load q={q}>{(d) => {
    const rows = (list.data ?? []).filter((i) => i.id === iid)
    const row = rows[0]
    const chart = d.platform === 'chart'
    const siblings = (list.data ?? []).filter((i) => row && i.tagDigest === row.tagDigest && i.repository === row.repository && i.tag === row.tag)
    return (
      <Page title={`${row ? row.registry + '/' : ''}${d.repository}${row ? ':' + row.tag : ''}`} hint={chart ? 'Helm chart' : d.platform} action={!chart && <Menu><MenuTrigger asChild><Button variant="outline"><Download aria-hidden />SBOM</Button></MenuTrigger><MenuContent label="Download SBOM">{([['spdx', 'SPDX JSON'], ['cyclonedx', 'CycloneDX JSON']] as const).map(([f, t]) => <MenuItem key={f} asChild><a href={`/api/v1/projects/${pid}/images/${iid}/sbom/${f}`} download={`${d.repository.replaceAll('/', '_')}-${shortDigest(d.digest)}.${f}.json`}>{t}</a></MenuItem>)}</MenuContent></Menu>}>
        {!d.complete && <Alert tone="warn" title="The scan is incomplete, so this image is never pushed"><ul className="list-disc pl-5">{d.reasons.map((r) => <li key={r}>{r}</li>)}</ul></Alert>}
        {d.unchecked && <Alert tone="warn">{d.unchecked}</Alert>}
        <Card><CardHead title="Details" action={row && <Status s={row.status} />} /><div className="space-y-4 p-5">
          {row?.message && <Alert tone={row.status === 'pushed' ? 'good' : 'warn'}>{row.message}</Alert>}
          <Facts items={[['Digest', <span key="d" className="flex items-center gap-1"><Mono className="break-all">{d.digest}</Mono><CopyButton text={d.digest} label="Copy the digest" /></span>], ['Size', bytes(d.size)],
            ['Platforms of this tag', siblings.length ? <span key="p" className="flex flex-wrap gap-1.5">{siblings.map((s) => s.id === iid ? <Badge key={s.id} tone="info">{s.platform}</Badge> : <Link key={s.id} className="text-primary underline" to={`/p/${pid}/images/${s.id}`}>{s.platform}</Link>)}</span> : d.platform],
            ['Tags', rows.map((r) => r.tag).join(', ') || 'none'], ['Cache', row?.cached ? 'In the builder cache' : 'Not cached'], ['Scanned', <When key="w" at={d.scannedAt} />]]} /></div></Card>
        <Card><CardHead title="Signatures" hint="Ours, in the internal registry" />{d.signatures.length ? <Table label="Signatures"><thead><tr><Th>Pushed as</Th><Th>Key</Th><Th>Signature</Th><Th>Signed</Th></tr></thead><tbody>{d.signatures.map((s) => <tr key={s.destination + s.signature}><Td className="min-w-44 wrap-anywhere">{s.destination}</Td><Td>{s.key} <Badge tone={s.keyState === 'active' ? 'good' : 'neutral'}>{word(s.keyState)}</Badge></Td><Td><Mono>{shortDigest(s.signature)}</Mono></Td><Td><When at={s.signedAt} /></Td></tr>)}</tbody></Table> : row?.status === 'pushed' ? <Empty title="Not signed">It was pushed without our signature.</Empty> : <Empty title="Not in the internal registry">Unless signing is off, it is signed when it is pushed.</Empty>}</Card>
        <Card className="p-5"><Tabs defaultValue="findings">
          <TabList label="Contents"><Tab value="findings">{chart ? `Misconfigurations (${d.misconfigurations.length})` : `Findings (${d.findings.length})`}</Tab>{!chart && <Tab value="sbom">SBOM</Tab>}{d.unscannable.length > 0 && <Tab value="unscannable">Unscannable ({d.unscannable.length})</Tab>}</TabList>
          <TabPanel value="findings">{chart ? <Misconfigurations list={d.misconfigurations} /> : <Findings findings={d.findings} repository={d.repository} registry={row?.registry} scanned={!!d.scannedAt} />}</TabPanel>
          {!chart && <TabPanel value="sbom"><Sbom pid={pid} iid={iid} /></TabPanel>}
          <TabPanel value="unscannable"><Table label="Unscannable files"><thead><tr><Th>File</Th><Th>Why</Th></tr></thead><tbody>{d.unscannable.map((u) => <tr key={u.path}><Td><Mono className="break-all">{u.path}</Mono></Td><Td>{u.reason}</Td></tr>)}</tbody></Table></TabPanel>
        </Tabs></Card>
      </Page>
    )
  }}</Load>
}

function Misconfigurations({ list, label = 'Misconfigurations' }: { list: S['Misconfiguration'][]; label?: string }) {
  const pg = usePage(list)
  if (!list.length) return <Empty title="No misconfiguration was found" />
  return <><p className="mb-3 text-sm text-muted">They are reported and never block a push.</p><Table label={label}><thead><tr><Th>Severity</Th><Th>Check</Th><Th>File</Th><Th>Message</Th></tr></thead><tbody>{pg.rows.map((m, i) => <tr key={i}><Td><Severity s={m.severity} /></Td><Td><span className="font-medium">{m.title}</span><span className="block text-xs text-muted">{m.id}</span></Td><Td><Mono className="break-all">{m.file}</Mono></Td><Td>{m.message}</Td></tr>)}</tbody></Table><Pager {...pg} noun="finding" /></>
}

type FindingsProps = { findings: (S['Finding'] & { platforms?: string[] })[]; repository: string; registry?: string; scanned: boolean; of?: number; label?: string; size?: number }

/** Findings of one image, or of all platforms of a tag when "of" says how many there are. */
function Findings({ findings, repository, registry, scanned, of = 1, label = 'Findings', size }: FindingsProps) {
  const { pid, contribute, project } = useProject()
  const qc = useQueryClient()
  const toast = useToast()
  const [text, setText] = useState('')
  const [sev, setSev] = useState('')
  const [item, setItem] = useState<S['InboxItem'] | null>(null)
  const inbox = useQuery({ queryKey: ['p', pid, 'inbox'], queryFn: () => call(api.GET('/projects/{projectId}/risks/inbox', { params: { path: { projectId: pid } } })) })
  const pipe = useQuery({ queryKey: ['p', pid, 'pipeline'], queryFn: () => call(api.GET('/projects/{projectId}/pipeline', { params: { path: { projectId: pid } } })) })
  const rows = useMemo(() => findings.filter((f) => (!sev || (sev === 'kev' ? f.kev : sev === 'blocking' ? isBlocking(f) && !f.decision?.covers : f.severity === sev)) && (!text || `${f.id} ${f.package} ${f.title ?? ''}`.toLowerCase().includes(text.toLowerCase()))), [findings, text, sev])
  const pg = usePage(rows, size)
  const waiting = useMemo(() => new Map((inbox.data ?? []).filter((x) => x.repository === repository && x.registry === registry).map((x) => [[x.vuln, x.family, x.package, x.version].join('|'), x])), [inbox.data, repository, registry])
  const key = (f: S['Finding']) => [f.id, f.family, f.package, f.version].join('|')
  const can = contribute && !project?.archived
  const open = (f: S['Finding']) => can && isBlocking(f) ? waiting.get(key(f)) : undefined
  const sel = useSelection(rows, key, (f) => !!open(f))
  const [many, setMany] = useState(false)
  if (!findings.length) return <Empty icon={<FileSearch />} title={scanned ? 'No vulnerabilities were found' : 'Not scanned yet'} />
  return <>
    <div className="mb-4 flex flex-col gap-3 sm:flex-row"><Input type="search" aria-label="Filter by CVE or package" placeholder="CVE or package" value={text} onChange={(e) => { setText(e.target.value); pg.go(0) }} className="sm:max-w-sm" />
      <Select aria-label="Filter by severity" value={sev} onChange={(e) => { setSev(e.target.value); pg.go(0) }} className="sm:w-48"><option value="">All severities</option><option value="blocking">Blocking</option><option value="kev">Known exploited</option>{['critical', 'high', 'medium', 'low'].map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}</Select>
      {sel.list.length > 0 && <Button className="sm:ml-auto" onClick={() => setMany(true)}>Assess {sel.list.length} selected</Button>}</div>
    {!rows.length ? <Empty title="No finding matches this filter" /> : <Table label={label}><thead><tr>{can && <Th><PickAll s={sel} noun="finding" /></Th>}<Th>Severity</Th><Th>Vulnerability</Th><Th>Package</Th>{of > 1 && <Th>Platforms</Th>}<Th>Fixed in</Th><Th>Sources</Th><Th>EPSS</Th><Th>Decision</Th><Th><span className="sr-only">Action</span></Th></tr></thead>
      <tbody>{pg.rows.map((f) => {
        const blocks = isBlocking(f), w = open(f)
        return <tr key={key(f)}>
          {can && <Td><Pick s={sel} x={f} label={`${f.id} in ${f.package} ${f.version}`} /></Td>}
          <Td><Severity s={f.severity} rated={f.rated} />{f.kev && <span className="mt-1 block"><Kev /></span>}</Td>
          <Td><span className="font-medium">{f.id}</span>{f.title && <span className="line-clamp-2 max-w-sm text-muted">{f.title}</span>}<span className="text-xs text-muted">{[f.cvss !== undefined && `CVSS ${f.cvss.toFixed(1)}`, ...(f.cwe ?? [])].filter(Boolean).join(', ')}</span></Td>
          <Td><span className="font-medium">{f.package}</span><span className="block text-xs text-muted">{f.version}{f.binaries && f.binaries.length > 0 && `, in ${f.binaries.slice(0, 3).join(', ')}${f.binaries.length > 3 ? '…' : ''}`}</span></Td>
          {of > 1 && <Td className="text-xs">{f.platforms?.length === of ? 'All' : f.platforms?.join(', ')}</Td>}
          <Td>{f.fixed ?? <span className="text-muted">No fix</span>}</Td><Td className="text-xs">{f.sources.join(', ')}</Td><Td className="tabular-nums">{f.epss !== undefined ? `${(f.epss * 100).toFixed(1)}%` : '–'}</Td>
          <Td>{!blocks ? <span className="text-muted">Does not block</span> : f.decision ? <><Link to={`/p/${pid}/risks/${f.decision.entryId}`} className="underline"><Status s={f.decision.status} label={word(f.decision.status)} /></Link><span className="mt-1 block text-xs text-muted">until {f.decision.expiresOn}{f.decision.comment && `: ${f.decision.comment}`}</span>{f.decision.status === 'validated' && !f.decision.covers && <span className="text-xs text-high">Does not cover it any more</span>}</> : <Badge tone="critical">None</Badge>}</Td>
          <Td className="text-right">{w && <Button size="sm" variant="outline" aria-label={`Assess ${f.id} in ${f.package}`} onClick={() => setItem(w)}>Assess</Button>}</Td></tr>
      })}</tbody></Table>}
    <Pager {...pg} noun="finding" />
    {many && <AssessMany items={sel.list.flatMap((f) => open(f) ?? [])} close={(done) => { setMany(false); if (done) sel.clear() }} />}
    <Dialog open={!!item} onOpenChange={(o) => !o && setItem(null)} wide title={`Assess ${item?.vuln ?? ''}`} description="A risk manager decides on your request.">
      {item && pipe.data && <AssessmentForm policy={pipe.data.policy} start={item.suggested} action="Submit for validation" cancel={() => setItem(null)} subject={{ ...item, where: `${item.registry}/${item.repository}` }} submit={async (assessment) => {
        const { registryId, repository, vuln, family, version } = item
        await call(api.POST('/projects/{projectId}/risks', { params: { path: { projectId: pid } }, body: { registryId, repository, vuln, family, package: item.package, version, assessment } }))
        toast(`${vuln} now waits for validation.`); setItem(null); await qc.invalidateQueries({ queryKey: ['p', pid] })
      }} />}
    </Dialog>
  </>
}

type Component = { type?: string; name?: string; version?: string; purl?: string; licenses?: { license?: { id?: string; name?: string }; expression?: string }[] }

function Sbom({ pid, iid }: { pid: string; iid: string }) {
  const [text, setText] = useState('')
  const q = useQuery({ queryKey: ['p', pid, 'sbom', iid], staleTime: Infinity, queryFn: async () => { const raw = await call(api.GET('/projects/{projectId}/images/{imageId}/sbom/{format}', { params: { path: { projectId: pid, imageId: iid, format: 'cyclonedx' } }, parseAs: 'text' })); return ((JSON.parse(raw as unknown as string) as { components?: Component[] }).components ?? []).filter((c) => c.type !== 'file') } })
  const rows = useMemo(() => (q.data ?? []).filter((c) => !text || `${c.name} ${c.version} ${c.purl}`.toLowerCase().includes(text.toLowerCase())), [q.data, text])
  const pg = usePage(rows)
  return <Load q={q}>{(all) => !all.length ? <Empty title="The SBOM lists no packages" /> : <>
    <Input type="search" aria-label="Filter packages" placeholder="Package, version or purl" value={text} onChange={(e) => { setText(e.target.value); pg.go(0) }} className="mb-4 sm:max-w-sm" />
    <Table label="Packages"><thead><tr><Th>Package</Th><Th>Version</Th><Th>Licenses</Th><Th>Package URL</Th></tr></thead><tbody>{pg.rows.map((c, i) => <tr key={i}><Td className="font-medium">{c.name}</Td><Td>{c.version}</Td><Td>{(c.licenses ?? []).map((l) => l.expression ?? l.license?.id ?? l.license?.name).filter(Boolean).join(', ')}</Td><Td><Mono className="break-all text-muted">{c.purl}</Mono></Td></tr>)}</tbody></Table>
    <Pager {...pg} noun="package" /></>}</Load>
}
