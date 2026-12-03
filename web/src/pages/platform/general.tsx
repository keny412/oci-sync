// SPDX-License-Identifier: Apache-2.0

import { useInfiniteQuery, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, Plus, ScrollText, Trash2 } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { Link } from 'react-router'
import { Confirm, FormError, Load, Page, When } from '@/components/app/common'
import { PolicyFields } from '@/components/app/policy'
import { useDebounced } from '@/components/app/search'
import { Button } from '@/components/ui/button'
import { Check, Field, Input, Select, Textarea } from '@/components/ui/form'
import { Actions, Dialog, useToast } from '@/components/ui/overlay'
import { Alert, Badge, Card, CardHead, Empty, Mono, Table, Td, Th } from '@/components/ui/surface'
import { api, call, type S } from '@/lib/api'
import { bytes, count, utc } from '@/lib/format'
import { word } from '@/lib/risk'
import { useSave } from '../project/settings'

const useAll = () => useQuery({ queryKey: ['platform', 'projects'], queryFn: () => call(api.GET('/platform/projects')) })

export function Projects() {
  const q = useAll()
  const qc = useQueryClient()
  const toast = useToast()
  const [open, setOpen] = useState(false)
  const [own, setOwn] = useState<S['Project'] | null>(null)
  const [f, set] = useState({ slug: '', displayName: '', description: '', owner: '' })
  const s = useSave(['platform'])
  const done = () => { void qc.invalidateQueries({ queryKey: ['projects'] }); void qc.invalidateQueries({ queryKey: ['me'] }) }
  return (
    <Page title="Projects" hint="Administrators create projects, appoint owners, and have an owner's rights in every project." action={<Button onClick={() => { set({ slug: '', displayName: '', description: '', owner: '' }); setOpen(true) }}><Plus aria-hidden />New project</Button>}>
      <Card><Load q={q}>{(list) => !list.length ? <Empty title="No projects yet" /> : <Table label="Projects"><thead><tr><Th>Project</Th><Th>Destination</Th><Th>Created</Th><Th>State</Th><Th><span className="sr-only">Actions</span></Th></tr></thead><tbody>{list.map((p) => <tr key={p.id}><Td><Link className="font-medium text-primary underline" to={`/p/${p.id}`}>{p.displayName}</Link><span className="block text-xs text-muted">{p.description}</span></Td><Td><Mono className="break-all">{p.destination}</Mono></Td><Td><When at={p.createdAt} /></Td><Td>{p.archived ? <Badge>Archived</Badge> : <Badge tone="good">Active</Badge>}</Td>
        <Td className="text-right whitespace-nowrap"><span className="inline-flex gap-2">{!p.archived && <Button size="sm" variant="outline" aria-label={`Appoint an owner of ${p.displayName}`} onClick={() => setOwn(p)}>Appoint owner</Button>}
          <Confirm title={`${p.archived ? 'Restore' : 'Archive'} ${p.displayName}?`} text={<p>{p.archived ? 'Its rules run again on their schedules.' : 'Nothing runs or changes any more. Its history stays, and it can be restored.'}</p>} action={p.archived ? 'Restore' : 'Archive'} danger={!p.archived} trigger={(o) => <Button size="sm" variant="outline" onClick={o} aria-label={`${p.archived ? 'Restore' : 'Archive'} ${p.displayName}`}>{p.archived ? 'Restore' : 'Archive'}</Button>} run={async () => { await call(api.PUT('/platform/projects/{projectId}/archived', { params: { path: { projectId: p.id } }, body: { archived: !p.archived } })); toast(p.archived ? 'The project was restored.' : 'The project was archived.'); await qc.invalidateQueries({ queryKey: ['platform'] }); done() }} /></span></Td></tr>)}</tbody></Table>}</Load></Card>
      <Dialog open={open} onOpenChange={setOpen} title="New project"><form className="space-y-4" onSubmit={async (e) => { e.preventDefault(); if (await s.save(() => call(api.POST('/platform/projects', { body: f })), 'The project was created.')) { setOpen(false); done() } }}>
        <Field label="Name" required>{(a) => <Input {...a} maxLength={100} value={f.displayName} onChange={(e) => set({ ...f, displayName: e.target.value })} />}</Field>
        <Field label="Path" required hint="Lower case. It becomes part of every image name and cannot be changed.">{(a) => <Input {...a} className="font-mono" minLength={2} maxLength={63} pattern="[a-z0-9]+([._\-][a-z0-9]+)*" autoCapitalize="none" value={f.slug} onChange={(e) => set({ ...f, slug: e.target.value })} />}</Field>
        <Field label="Description">{(a) => <Textarea {...a} maxLength={2000} value={f.description} onChange={(e) => set({ ...f, description: e.target.value })} />}</Field>
        <Field label="First owner" required hint="Username in the company directory">{(a) => <Input {...a} maxLength={128} autoCapitalize="none" value={f.owner} onChange={(e) => set({ ...f, owner: e.target.value })} />}</Field>
        <FormError error={s.error} /><Actions><Button variant="outline" onClick={() => setOpen(false)}>Cancel</Button><Button type="submit" busy={s.busy}>Create</Button></Actions></form></Dialog>
      {own && <NameDialog title={`Appoint an owner of ${own.displayName}`} action="Appoint" close={() => setOwn(null)} run={(username) => call(api.PUT('/platform/projects/{projectId}/owners/{username}', { params: { path: { projectId: own.id, username } } }))} done="The owner was appointed." />}
    </Page>
  )
}

function NameDialog({ title, action, run, close, done, label = 'Username', hint = 'As in the company directory', children }: { title: string; action: string; run: (u: string) => Promise<unknown>; close: () => void; done: string; label?: string; hint?: string; children?: ReactNode }) {
  const [u, set] = useState('')
  const s = useSave(['platform'])
  return <Dialog open onOpenChange={(o) => !o && close()} title={title}><form className="space-y-4" onSubmit={async (e) => { e.preventDefault(); if (await s.save(() => run(u.trim()), done)) close() }}>
    <Field label={label} required hint={hint}>{(a) => <Input {...a} maxLength={256} autoCapitalize="none" spellCheck={false} value={u} onChange={(e) => set(e.target.value)} />}</Field>{children}<FormError error={s.error} /><Actions><Button variant="outline" onClick={close}>Cancel</Button><Button type="submit" busy={s.busy}>{action}</Button></Actions></form></Dialog>
}

export function Roles() {
  const roles = useQuery({ queryKey: ['platform', 'roles'], queryFn: () => call(api.GET('/platform/roles')) })
  const groups = useQuery({ queryKey: ['platform', 'group-roles'], queryFn: () => call(api.GET('/platform/group-roles')) })
  const [grantGroup, setGrantGroup] = useState<S['PlatformRole'] | null>(null)
  const rms = useQuery({ queryKey: ['platform', 'risk-managers'], queryFn: () => call(api.GET('/platform/risk-managers')) })
  const projects = useAll()
  const qc = useQueryClient()
  const toast = useToast()
  const [grant, setGrant] = useState<S['PlatformRole'] | null>(null)
  const [pid, setPid] = useState('')
  const [rm, setRm] = useState(false)
  const gone = async (what: string) => { toast(what); await qc.invalidateQueries({ queryKey: ['platform'] }); await qc.invalidateQueries({ queryKey: ['me'] }) }
  return (
    <Page title="Roles and identity" hint="People sign in with the company directory. A local break-glass account exists for emergencies.">
      <div className="grid items-start gap-5 xl:grid-cols-2">
        <Card><CardHead title="Platform roles" action={<span className="flex gap-2">{(['platform_admin', 'auditor'] as const).map((r) => <Button key={r} size="sm" variant="outline" onClick={() => setGrant(r)}><Plus aria-hidden />{word(r)}</Button>)}</span>} />
          <Load q={roles}>{(list) => !list.length ? <Empty title="Nobody holds a platform role" /> : <Table label="Platform roles"><thead><tr><Th>User</Th><Th>Role</Th><Th><span className="sr-only">Revoke</span></Th></tr></thead><tbody>{list.map((g) => <tr key={g.userId + g.role}><Td><span className="font-medium">{g.displayName}</span><span className="block text-xs text-muted">{g.username}</span></Td><Td>{word(g.role)}</Td><Td className="text-right"><Confirm title={`Revoke ${word(g.role)} from ${g.displayName}?`} text={<p>It takes effect at once.</p>} action="Revoke" danger trigger={(o) => <Button size="sm" variant="outline" onClick={o} aria-label={`Revoke ${word(g.role)} from ${g.displayName}`}>Revoke</Button>} run={async () => { await call(api.DELETE('/platform/roles/{role}/{username}', { params: { path: { role: g.role, username: g.username } } })); await gone('The role was revoked.') }} /></Td></tr>)}</tbody></Table>}</Load></Card>
        <Card><CardHead title="Platform roles of directory groups" hint="Everyone in the group has the role" action={<span className="flex gap-2">{(['platform_admin', 'auditor'] as const).map((r) => <Button key={r} size="sm" variant="outline" onClick={() => setGrantGroup(r)} aria-label={`Grant ${word(r)} to a group`}><Plus aria-hidden />{word(r)}</Button>)}</span>} />
          <Load q={groups}>{(list) => !list.length ? <Empty title="No group holds a platform role" /> : <Table label="Platform roles of directory groups"><thead><tr><Th>Group</Th><Th>Role</Th><Th><span className="sr-only">Revoke</span></Th></tr></thead><tbody>{list.map((g) => <tr key={g.groupId + g.role}><Td><span className="font-medium">{g.name}</span><Mono className="block text-xs break-all text-muted">{g.dn}</Mono></Td><Td>{word(g.role)}</Td><Td className="text-right"><Confirm title={`Revoke ${word(g.role)} from group ${g.name}?`} text={<p>Its members lose the role at once, unless they hold it themselves.</p>} action="Revoke" danger trigger={(o) => <Button size="sm" variant="outline" onClick={o} aria-label={`Revoke ${word(g.role)} from group ${g.name}`}>Revoke</Button>} run={async () => { await call(api.DELETE('/platform/group-roles/{role}/{group}', { params: { path: { role: g.role, group: g.name } } })); await gone('The role was revoked.') }} /></Td></tr>)}</tbody></Table>}</Load></Card>
        <Card><CardHead title="Risk managers" hint="They decide on risks of the projects assigned to them" action={<Button size="sm" variant="outline" disabled={!projects.data?.length} onClick={() => { setPid(projects.data?.[0]?.id ?? ''); setRm(true) }}><Plus aria-hidden />Assign</Button>} />
          <Load q={rms}>{(list) => !list.length ? <Empty title="No risk managers yet">Without one, no risk can be validated.</Empty> : <Table label="Risk managers"><thead><tr><Th>User</Th><Th>Project</Th><Th><span className="sr-only">Remove</span></Th></tr></thead><tbody>{list.map((g) => <tr key={g.userId + g.projectId}><Td><span className="font-medium">{g.displayName}</span><span className="block text-xs text-muted">{g.username}</span></Td><Td>{g.projectSlug}</Td><Td className="text-right"><Confirm title={`Remove ${g.displayName} as risk manager of ${g.projectSlug}?`} text={<p>What they decided stays valid.</p>} action="Remove" danger trigger={(o) => <Button size="sm" variant="outline" onClick={o} aria-label={`Remove ${g.displayName} from ${g.projectSlug}`}>Remove</Button>} run={async () => { await call(api.DELETE('/platform/risk-managers/{projectId}/{username}', { params: { path: { projectId: g.projectId, username: g.username } } })); await gone('The risk manager was removed.') }} /></Td></tr>)}</tbody></Table>}</Load></Card>
      </div>
      {grant && <NameDialog title={`Grant ${word(grant)}`} action="Grant" close={() => setGrant(null)} done="The role was granted." run={(username) => call(api.PUT('/platform/roles/{role}/{username}', { params: { path: { role: grant, username } } }))} />}
      {grantGroup && <NameDialog title={`Grant ${word(grantGroup)} to a group`} action="Grant" label="Group" hint="Its name in the company directory" close={() => setGrantGroup(null)} done="The role was granted." run={(group) => call(api.PUT('/platform/group-roles/{role}/{group}', { params: { path: { role: grantGroup, group } } }))}>
        {grantGroup === 'platform_admin' && <Alert tone="warn">Whoever can change this group in the directory can then make anyone a platform admin.</Alert>}</NameDialog>}
      {rm && <AssignDialog projects={projects.data ?? []} pid={pid} setPid={setPid} close={() => setRm(false)} />}
    </Page>
  )
}

function AssignDialog({ projects, pid, setPid, close }: { projects: S['Project'][]; pid: string; setPid: (s: string) => void; close: () => void }) {
  const [u, set] = useState('')
  const s = useSave(['platform'])
  return <Dialog open onOpenChange={(o) => !o && close()} title="Assign a risk manager"><form className="space-y-4" onSubmit={async (e) => { e.preventDefault(); if (await s.save(() => call(api.PUT('/platform/risk-managers/{projectId}/{username}', { params: { path: { projectId: pid, username: u.trim() } } })), 'The risk manager was assigned.')) close() }}>
    <Field label="Project">{(a) => <Select {...a} value={pid} onChange={(e) => setPid(e.target.value)}>{projects.map((p) => <option key={p.id} value={p.id}>{p.displayName}</option>)}</Select>}</Field><Field label="Username" required>{(a) => <Input {...a} maxLength={128} autoCapitalize="none" spellCheck={false} value={u} onChange={(e) => set(e.target.value)} />}</Field><FormError error={s.error} /><Actions><Button variant="outline" onClick={close}>Cancel</Button><Button type="submit" busy={s.busy}>Assign</Button></Actions></form></Dialog>
}

const feedText: Record<string, string> = { 'trivy-db': 'Primary for operating system packages', osv: 'Primary for language packages, cross-check for distributions', 'trivy-java-db': 'Identifies Java archives', nvd: 'Enrichment: CVSS and CWE', kev: 'Priority: known exploited', epss: 'Priority: likelihood of exploitation', 'trivy-checks': 'Misconfiguration checks for Helm charts (optional)' }

export function Databases() {
  const q = useQuery({ queryKey: ['platform', 'feeds'], refetchInterval: 15_000, queryFn: () => call(api.GET('/platform/vuln-feeds')) })
  const toast = useToast()
  const s = useSave(['platform', 'feeds'])
  const order = Object.keys(feedText)
  return (
    <Page title="Vulnerability databases" hint="Mirrored into the internal registry every six hours. The gate uses the highest severity any source reports." action={<Button variant="outline" busy={s.busy} onClick={() => s.save(() => call(api.POST('/platform/vuln-feeds-refresh')), 'The update is queued.')}>Update now</Button>}>
      <Alert>If Trivy or OSV is on and its data is missing or too old, every scan is incomplete and nothing is pushed.</Alert>
      <FormError error={s.error} />
      <Card><Load q={q}>{(list) => <Table label="Vulnerability databases"><thead><tr><Th>Database</Th><Th>Data from</Th><Th>Records</Th><Th>Max age (hours)</Th><Th>On</Th></tr></thead><tbody>{[...list].sort((a, b) => order.indexOf(a.name) - order.indexOf(b.name)).map((f) => <FeedRow key={f.name + f.enabled + f.maxAgeHours} f={f} saved={(m) => toast(m)} />)}</tbody></Table>}</Load></Card>
    </Page>
  )
}

function FeedRow({ f, saved }: { f: S['Feed']; saved: (m: string) => void }) {
  const [age, setAge] = useState(String(f.maxAgeHours))
  const s = useSave(['platform', 'feeds'])
  const put = (enabled: boolean, maxAgeHours: number) => s.save(() => call(api.PUT('/platform/vuln-feeds/{feed}', { params: { path: { feed: f.name as 'osv' } }, body: { enabled, maxAgeHours } })), `${f.name} was updated.`)
  void saved
  return <tr><Td><span className="font-medium">{f.name}</span><span className="block text-xs text-muted">{feedText[f.name]}</span>{f.message && <span className="mt-1 block text-xs text-critical">Last update failed: {f.message}</span>}{!!s.error && <FormError error={s.error} />}</Td>
    <Td>{!f.enabled ? <Badge>Off</Badge> : !f.updatedAt ? <Badge tone="medium">Never fetched</Badge> : <><Badge tone={f.stale ? 'critical' : 'good'}>{f.stale ? 'Stale' : 'Fresh'}</Badge> <When at={f.updatedAt} /></>}<span className="block text-xs text-muted">checked <When at={f.checkedAt} /></span></Td><Td className="tabular-nums">{count(f.records)}</Td>
    <Td><form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); void put(f.enabled, +age) }}><Input aria-label={`Maximum age of ${f.name} in hours`} type="number" min={1} max={8760} required className="w-24" value={age} onChange={(e) => setAge(e.target.value)} />{+age !== f.maxAgeHours && <Button size="sm" type="submit" busy={s.busy} className="h-10">Save</Button>}</form></Td>
    <Td><input type="checkbox" className="size-5 accent-primary" aria-label={`Use ${f.name}`} checked={f.enabled} disabled={s.busy} onChange={() => put(!f.enabled, f.maxAgeHours)} /></Td></tr>
}

export function Policies() {
  const q = useQuery({ queryKey: ['platform', 'policy'], queryFn: () => call(api.GET('/platform/policy')) })
  const w = useQuery({ queryKey: ['platform', 'window'], queryFn: () => call(api.GET('/platform/pull-window')) })
  return <Page title="Policies" hint="The maximums for every project. Projects can only be stricter."><Card><CardHead title="Risk policy" /><Load q={q}>{(d) => <PolicyForm key={JSON.stringify(d)} d={d} />}</Load></Card><Card className="max-w-xl"><CardHead title="Pull window" hint="Proposed schedules fall inside it" /><Load q={w} rows={2}>{(d) => <WindowForm key={d.start + d.end} d={d} />}</Load></Card></Page>
}

function PolicyForm({ d }: { d: S['PlatformPolicy'] }) {
  const [p, set] = useState(d.policy)
  const [r, setR] = useState(d.rating)
  const s = useSave(['platform', 'policy'])
  const looser = (r.ignoreCopiedScores && !d.rating.ignoreCopiedScores) || (r.unratedMedium && !d.rating.unratedMedium)
  return <form className="space-y-6 p-5" onSubmit={(e) => { e.preventDefault(); void s.save(() => call(api.PUT('/platform/policy', { body: { policy: p, rating: r } })), 'The policy was saved.') }}>
    <PolicyFields p={p} set={set} />
    <fieldset className="space-y-4 border-t pt-5"><legend className="sr-only">Severity</legend><p className="font-medium">What decides a severity</p>
      <Check label="Ignore scores that distributions only copy from NVD" hint="Debian, Ubuntu and Alpine pass on scores that are not their own rating" checked={r.ignoreCopiedScores} onChange={(e) => setR({ ...r, ignoreCopiedScores: e.target.checked })} /><Check label="Findings that nobody rates do not block" hint="Otherwise they count as High" checked={r.unratedMedium} onChange={(e) => setR({ ...r, unratedMedium: e.target.checked })} /></fieldset>
    {looser && <Alert tone="warn">This loosens the gate: images that are blocked today may be pushed.</Alert>}
    <FormError error={s.error} /><Actions><Button type="submit" busy={s.busy}>Save</Button></Actions></form>
}

function WindowForm({ d }: { d: S['PullWindow'] }) {
  const [w, set] = useState(d)
  const s = useSave(['platform', 'window'])
  return <form className="space-y-4 p-5" onSubmit={(e) => { e.preventDefault(); void s.save(() => call(api.PUT('/platform/pull-window', { body: w })), 'The pull window was saved.') }}><div className="grid grid-cols-2 gap-4"><Field label="From (UTC)" required>{(a) => <Input {...a} type="time" value={w.start} onChange={(e) => set({ ...w, start: e.target.value })} />}</Field><Field label="To (UTC)" required>{(a) => <Input {...a} type="time" value={w.end} onChange={(e) => set({ ...w, end: e.target.value })} />}</Field></div><FormError error={s.error} /><Actions><Button type="submit" busy={s.busy}>Save</Button></Actions></form>
}

export function Cache() {
  const q = useQuery({ queryKey: ['platform', 'cache'], refetchInterval: 15_000, queryFn: () => call(api.GET('/platform/cache')) })
  const toast = useToast()
  const qc = useQueryClient()
  return (
    <Page title="Builder cache" hint="Keeps pulled layers for a while, so they are not pulled again. It is never served as a registry." action={<Confirm title="Purge the cache?" text={<p>Everything that is not in use right now is deleted. The next runs pull it again.</p>} action="Purge now" danger trigger={(o) => <Button variant="outline" onClick={o}><Trash2 aria-hidden />Purge now</Button>} run={async () => { await call(api.POST('/platform/cache/purge')); toast('The purge is queued.'); await qc.invalidateQueries({ queryKey: ['platform', 'cache'] }) }} />}>
      <Load q={q}>{(c) => {
        const quota = c.settings.quotaGb * 2 ** 30, share = Math.min(1, c.usedBytes / quota), ratio = c.hits + c.misses ? c.hits / (c.hits + c.misses) : 0
        return <><Card className="space-y-4 p-5"><div className="flex flex-wrap items-baseline justify-between gap-2"><p><span className="text-2xl font-semibold">{bytes(c.usedBytes)}</span> <span className="text-muted">of {count(c.settings.quotaGb)} GB</span></p><span className="text-sm text-muted">{(share * 100).toFixed(1)}% used</span></div>
          <div role="meter" aria-label="Cache use" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(share * 100)} className="h-3 overflow-hidden rounded-full bg-accent"><div className={c.nearQuota ? 'h-full rounded-full bg-danger' : 'h-full rounded-full bg-primary'} style={{ width: `${share * 100}%` }} /></div>
          {c.nearQuota && <Alert tone="warn">The cache is at 90% or more. The oldest images are deleted when it is full.</Alert>}
          <dl className="grid grid-cols-2 gap-4 sm:grid-cols-5">{([['Images', count(c.images)], ['Layers', count(c.layers)], ['Oldest image', <When key="o" at={c.oldest} />], ['Hit ratio', `${(ratio * 100).toFixed(0)}%`], ['Saved', bytes(c.bytesSaved)]] as const).map(([k, v]) => <div key={k}><dt className="text-sm text-muted">{k}</dt><dd className="text-lg font-semibold">{v}</dd></div>)}</dl></Card>
          <Card className="max-w-xl"><CardHead title="Limits" hint="Images older than the retention are deleted daily at 07:00 UTC" /><CacheForm key={c.settings.quotaGb + '/' + c.settings.retentionDays} d={c.settings} /></Card></>
      }}</Load>
    </Page>
  )
}

function CacheForm({ d }: { d: S['CacheSettings'] }) {
  const [quota, setQ] = useState(String(d.quotaGb))
  const [days, setD] = useState(String(d.retentionDays))
  const s = useSave(['platform', 'cache'])
  return <form className="space-y-4 p-5" onSubmit={(e) => { e.preventDefault(); void s.save(() => call(api.PUT('/platform/cache', { body: { quotaGb: +quota, retentionDays: +days } })), 'The cache limits were saved.') }}><div className="grid grid-cols-2 gap-4"><Field label="Quota (GB)" required>{(a) => <Input {...a} type="number" min={1} max={1000000} value={quota} onChange={(e) => setQ(e.target.value)} />}</Field><Field label="Retention (days)" required>{(a) => <Input {...a} type="number" min={1} max={365} value={days} onChange={(e) => setD(e.target.value)} />}</Field></div>
    {+quota < d.quotaGb && <Alert tone="warn">A smaller quota deletes the oldest images at the next cleanup.</Alert>}<FormError error={s.error} /><Actions><Button type="submit" busy={s.busy}>Save</Button></Actions></form>
}

export function Firewall() {
  const q = useQuery({ queryKey: ['platform', 'firewall'], queryFn: () => call(api.GET('/platform/firewall')) })
  return (
    <Page title="Firewall allowlist" hint="Every host the builder needs, from the enabled registries and databases. The API needs no access to the internet." action={<Button variant="outline" asChild><a href="/api/v1/platform/firewall.csv" download="oci-sync-firewall.csv"><Download aria-hidden />Export CSV</a></Button>}>
      <Load q={q}>{(d) => <>
        {d.notes.length > 0 && <Alert tone="warn" title="The list may not be complete yet"><ul className="list-disc space-y-1 pl-5">{d.notes.map((n) => <li key={n}>{n}</li>)}</ul></Alert>}
        <Card>{!d.entries.length ? <Empty title="Nothing to allow yet" /> : <Table label="Firewall allowlist"><thead><tr><Th>Host</Th><Th>Port</Th><Th>Route</Th><Th>Needed for</Th><Th>How it is known</Th></tr></thead><tbody>{d.entries.map((e) => <tr key={e.host + e.port + e.route}><Td><Mono className="break-all">{e.host}</Mono></Td><Td>{e.port}</Td><Td>{e.route === 'proxy' ? <Badge tone="info">Through the proxy</Badge> : <Badge>Direct</Badge>}</Td><Td>{e.purposes.join(', ')}</Td><Td>{{ observed: <Badge tone="good">Seen in use</Badge>, configured: <Badge>Configured</Badge>, documented: <Badge tone="medium">From documentation</Badge> }[e.basis]}</Td></tr>)}</tbody></Table>}</Card>
      </>}</Load>
    </Page>
  )
}

export function Audit() {
  const [text, setText] = useState('')
  const [actor, setActor] = useState('')
  const [pid, setPid] = useState('')
  const [since, setSince] = useState('')
  const [until, setUntil] = useState('')
  const projects = useAll()
  const f = useDebounced(JSON.stringify({ q: text.trim(), actor: actor.trim(), projectId: pid, since: since && `${since}T00:00:00Z`, until: until && `${until}T23:59:59Z` }), 400)
  const query = Object.fromEntries(Object.entries(JSON.parse(f) as Record<string, string>).filter(([, v]) => v))
  const q = useInfiniteQuery({ queryKey: ['platform', 'audit', f], initialPageParam: undefined as number | undefined, getNextPageParam: (p: S['AuditPage']) => p.next, queryFn: ({ pageParam }) => call(api.GET('/platform/audit', { params: { query: { ...query, before: pageParam } } })) as Promise<S['AuditPage']> })
  return (
    <Page title="Audit log" hint="Every change: who, when, where, and the state before and after. It cannot be altered." action={<Button variant="outline" asChild><a href={`/api/v1/platform/audit.csv?${new URLSearchParams(query)}`} download="oci-sync-audit.csv"><Download aria-hidden />Export CSV</a></Button>}>
      <Card><div className="grid gap-3 border-b p-4 sm:grid-cols-2 xl:grid-cols-5">
        <Field label="Search">{(a) => <Input {...a} type="search" maxLength={200} value={text} onChange={(e) => setText(e.target.value)} />}</Field><Field label="User">{(a) => <Input {...a} autoCapitalize="none" value={actor} onChange={(e) => setActor(e.target.value)} />}</Field>
        <Field label="Project">{(a) => <Select {...a} value={pid} onChange={(e) => setPid(e.target.value)}><option value="">All and platform</option>{projects.data?.map((p) => <option key={p.id} value={p.id}>{p.displayName}</option>)}</Select>}</Field><Field label="From (UTC)">{(a) => <Input {...a} type="date" value={since} onChange={(e) => setSince(e.target.value)} />}</Field><Field label="To (UTC)">{(a) => <Input {...a} type="date" value={until} onChange={(e) => setUntil(e.target.value)} />}</Field></div>
        <Load q={{ ...q, data: q.data?.pages.flatMap((p) => p.entries) }}>{(rows) => !rows.length ? <Empty icon={<ScrollText />} title="Nothing matches" /> : <><ul className="divide-y">{rows.map((e) => <li key={e.id}><details><summary className="flex cursor-pointer flex-wrap items-baseline gap-x-3 gap-y-1 px-5 py-3 text-sm hover:bg-subtle"><time dateTime={e.at} className="text-muted tabular-nums">{utc(e.at)}</time><strong>{e.actor}</strong><Mono>{e.action}</Mono><span className="break-all">{e.target}</span><Badge>{e.scope === 'project' ? projects.data?.find((p) => p.id === e.projectId)?.slug ?? 'project' : 'platform'}</Badge></summary>
          <div className="grid gap-3 px-5 pb-4 text-sm md:grid-cols-2">{(['before', 'after'] as const).map((k) => <div key={k} className="min-w-0"><p className="text-xs font-semibold text-muted">{k === 'before' ? 'Before' : 'After'}</p><pre tabIndex={0} aria-label={`State ${k}`} className="mt-1 max-h-72 overflow-auto rounded-lg bg-subtle p-3 font-mono text-xs">{e[k] ? JSON.stringify(e[k], null, 2) : 'nothing'}</pre></div>)}<p className="text-xs text-muted md:col-span-2">From {e.remoteIp}, signed in with {e.authMethod}, request {e.requestId}</p></div></details></li>)}</ul>
          {q.hasNextPage && <div className="border-t p-4 text-center"><Button variant="outline" busy={q.isFetchingNextPage} onClick={() => q.fetchNextPage()}>Load older</Button></div>}</>}</Load></Card>
    </Page>
  )
}
