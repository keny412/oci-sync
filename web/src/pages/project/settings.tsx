// SPDX-License-Identifier: Apache-2.0

import { useQuery, useQueryClient } from '@tanstack/react-query'
import { UserPlus, Users } from 'lucide-react'
import { useState } from 'react'
import { useSearchParams } from 'react-router'
import { Confirm, FormError, Load, Page } from '@/components/app/common'
import { PolicyFields } from '@/components/app/policy'
import { Button } from '@/components/ui/button'
import { Check, Field, Input, Select, Textarea } from '@/components/ui/form'
import { Actions, Dialog, Tab, TabList, TabPanel, Tabs, useToast } from '@/components/ui/overlay'
import { Alert, Badge, Card, CardHead, Empty, Mono, Table, Td, Th } from '@/components/ui/surface'
import { api, call, message, type S } from '@/lib/api'
import { lines } from '@/lib/format'
import { word } from '@/lib/risk'
import { useMe, useProject } from '@/lib/session'

/** Runs a save, reports it, and reloads what it changed. */
export function useSave(key: unknown[]) {
  const qc = useQueryClient()
  const toast = useToast()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>()
  const save = async (fn: () => Promise<unknown>, done: string) => {
    setBusy(true); setError(undefined)
    try { await fn(); toast(done); await qc.invalidateQueries({ queryKey: key }); return true } catch (e) { setError(e); return false } finally { setBusy(false) }
  }
  return { busy, error, save }
}

export function ProjectSettings() {
  const { owner, project } = useProject()
  const [params, set] = useSearchParams()
  const edit = owner && !project?.archived
  return (
    <Page title="Project settings" hint={owner ? undefined : 'As the risk manager you can read these settings. The project owner edits them.'}>
      {project?.archived && <Alert tone="warn">This project is archived, so nothing can be changed.</Alert>}
      <Tabs value={params.get('tab') ?? 'general'} onValueChange={(tab) => set({ tab })}>
        <TabList label="Project settings"><Tab value="general">General</Tab><Tab value="members">Members</Tab><Tab value="policies">Policies</Tab><Tab value="notifications">Notifications</Tab></TabList>
        <TabPanel value="general"><General edit={edit} /></TabPanel>
        <TabPanel value="members"><div className="space-y-5"><Members edit={edit} /><Groups edit={edit} /></div></TabPanel>
        <TabPanel value="policies"><Policies edit={edit} /></TabPanel>
        <TabPanel value="notifications"><Notifications edit={edit} /></TabPanel>
      </Tabs>
    </Page>
  )
}

function General({ edit }: { edit: boolean }) {
  const { pid } = useProject()
  const params = { path: { projectId: pid } }
  const q = useQuery({ queryKey: ['p', pid, 'settings'], queryFn: () => call(api.GET('/projects/{projectId}/settings', { params })) })
  return <div className="grid items-start gap-5 xl:grid-cols-2"><Card><CardHead title="General" /><Load q={q}>{(d) => <GeneralForm key={JSON.stringify(d)} d={d} edit={edit} />}</Load></Card><Registries edit={edit} /></div>
}

function GeneralForm({ d, edit }: { d: S['ProjectSettings']; edit: boolean }) {
  const { pid } = useProject()
  const qc = useQueryClient()
  const [name, setName] = useState(d.displayName)
  const [text, setText] = useState(d.description)
  const [only, setOnly] = useState(d.ownersOnlyRules)
  const [narrow, setNarrow] = useState(!!d.pullWindow)
  const [win, setWin] = useState(d.pullWindow ?? d.platformPullWindow)
  const s = useSave(['p', pid])
  return (
    <form className="space-y-4 p-5" onSubmit={async (e) => {
      e.preventDefault()
      if (await s.save(() => call(api.PUT('/projects/{projectId}/settings', { params: { path: { projectId: pid } }, body: { displayName: name, description: text, ownersOnlyRules: only, ...(narrow ? { pullWindow: win } : {}) } })), 'The settings were saved.')) await qc.invalidateQueries({ queryKey: ['projects'] })
    }}>
      <fieldset disabled={!edit} className="space-y-4">
        <Field label="Name" required>{(a) => <Input {...a} maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <Field label="Description">{(a) => <Textarea {...a} maxLength={2000} value={text} onChange={(e) => setText(e.target.value)} />}</Field>
        <dl className="space-y-3 text-sm"><div><dt className="font-medium">Destination path</dt><dd><Mono className="break-all">{d.destination}</Mono> <span className="text-muted">(fixed)</span></dd></div><div><dt className="font-medium">Owners</dt><dd>{d.owners.join(', ')}</dd></div></dl>
        <Check label="Only owners may edit sync rules" checked={only} onChange={(e) => setOnly(e.target.checked)} />
        <Check label="Narrow the pull window" hint={`Proposed schedules fall inside it. The platform's is ${d.platformPullWindow.start} to ${d.platformPullWindow.end} UTC.`} checked={narrow} onChange={(e) => setNarrow(e.target.checked)} />
        {narrow && <div className="grid grid-cols-2 gap-4"><Field label="From (UTC)" required>{(a) => <Input {...a} type="time" value={win.start} onChange={(e) => setWin({ ...win, start: e.target.value })} />}</Field><Field label="To (UTC)" required>{(a) => <Input {...a} type="time" value={win.end} onChange={(e) => setWin({ ...win, end: e.target.value })} />}</Field></div>}
      </fieldset>
      <FormError error={s.error} />
      {edit && <Actions><Button type="submit" busy={s.busy}>Save</Button></Actions>}
    </form>
  )
}

function Registries({ edit }: { edit: boolean }) {
  const { pid } = useProject()
  const toast = useToast()
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['p', pid, 'choices'], queryFn: () => call(api.GET('/projects/{projectId}/settings/registries', { params: { path: { projectId: pid } } })) })
  const toggle = async (r: S['RegistryChoice']) => {
    const o = { params: { path: { projectId: pid, registryId: r.id } } }
    try { await (r.allowed ? call(api.DELETE('/projects/{projectId}/settings/registries/{registryId}', o)) : call(api.PUT('/projects/{projectId}/settings/registries/{registryId}', o))); toast(r.allowed ? `${r.name} is no longer allowed.` : `${r.name} is now allowed.`) } catch (e) { toast(message(e), true) }
    await qc.invalidateQueries({ queryKey: ['p', pid] })
  }
  return <Card><CardHead title="Allowed registries" hint="A new registry is off until an owner allows it here" /><Load q={q}>{(list) => !list.length ? <Empty title="The platform has no source registries yet" /> : <ul className="divide-y">{list.map((r) => <li key={r.id} className="flex items-center justify-between gap-3 px-5 py-3"><Check label={r.name} hint={`${word(r.type)}, pushed under ${r.alias}/`} checked={r.allowed} disabled={!edit} onChange={() => toggle(r)} />{!r.enabled && <Badge>Disabled by the platform</Badge>}</li>)}</ul>}</Load></Card>
}

function Members({ edit }: { edit: boolean }) {
  const { pid } = useProject()
  const me = useMe()
  const qc = useQueryClient()
  const toast = useToast()
  const [add, setAdd] = useState(false)
  const [name, setName] = useState('')
  const [role, setRole] = useState<S['ProjectRole']>('developer')
  const s = useSave(['p', pid, 'members'])
  const path = (username: string) => ({ params: { path: { projectId: pid, username } } })
  const q = useQuery({ queryKey: ['p', pid, 'members'], queryFn: () => call(api.GET('/projects/{projectId}/members', { params: { path: { projectId: pid } } })) })
  return (
    <Card><CardHead title="Members" action={edit && <Button size="sm" onClick={() => { setName(''); setAdd(true) }}><UserPlus aria-hidden />Add member</Button>} />
      <Load q={q}>{(list) => <Table label="Members"><thead><tr><Th>User</Th><Th>Role</Th><Th><span className="sr-only">Remove</span></Th></tr></thead><tbody>{list.map((m) => <tr key={m.userId}><Td><span className="font-medium">{m.displayName}</span><span className="block text-xs text-muted">{m.username}</span></Td>
        <Td>{edit ? <Select aria-label={`Role of ${m.displayName}`} className="w-44" value={m.role} onChange={async (e) => { const next = e.target.value as S['ProjectRole']; try { await call(api.PUT('/projects/{projectId}/members/{username}', { ...path(m.username), body: { role: next } })); toast(`${m.displayName} is now ${word(next).toLowerCase()}.`) } catch (x) { toast(message(x), true) } await qc.invalidateQueries() }}>{['owner', 'developer', 'read_only'].map((r) => <option key={r} value={r}>{word(r)}</option>)}</Select> : word(m.role)}</Td>
        <Td className="text-right">{edit && <Confirm title={`Remove ${m.displayName}?`} text={<p>{m.username === me.username ? 'You will lose access to this project.' : 'They lose access to this project. What they did stays on record.'}</p>} action="Remove" danger trigger={(o) => <Button size="sm" variant="outline" onClick={o} aria-label={`Remove ${m.displayName}`}>Remove</Button>} run={async () => { await call(api.DELETE('/projects/{projectId}/members/{username}', path(m.username))); toast(`${m.displayName} was removed.`); await qc.invalidateQueries() }} />}</Td></tr>)}</tbody></Table>}</Load>
      <Dialog open={add} onOpenChange={setAdd} title="Add member"><form className="space-y-4" onSubmit={async (e) => { e.preventDefault(); if (await s.save(() => call(api.PUT('/projects/{projectId}/members/{username}', { ...path(name.trim()), body: { role } })), `${name.trim()} was added.`)) setAdd(false) }}>
        <Field label="Username" required hint="As in the company directory">{(a) => <Input {...a} maxLength={128} autoCapitalize="none" spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <Field label="Role">{(a) => <Select {...a} value={role} onChange={(e) => setRole(e.target.value as S['ProjectRole'])}>{['owner', 'developer', 'read_only'].map((r) => <option key={r} value={r}>{word(r)}</option>)}</Select>}</Field>
        <FormError error={s.error} /><Actions><Button variant="outline" onClick={() => setAdd(false)}>Cancel</Button><Button type="submit" busy={s.busy}>Add</Button></Actions></form></Dialog>
    </Card>
  )
}

const roles = ['owner', 'developer', 'read_only'] as const

/** Directory groups: everyone in one has its role. Who is in it, the directory says. */
function Groups({ edit }: { edit: boolean }) {
  const { pid } = useProject()
  const qc = useQueryClient()
  const toast = useToast()
  const [add, setAdd] = useState(false)
  const [name, setName] = useState('')
  const [role, setRole] = useState<S['ProjectRole']>('developer')
  const s = useSave(['p', pid, 'groups'])
  const path = (group: string) => ({ params: { path: { projectId: pid, group } } })
  const q = useQuery({ queryKey: ['p', pid, 'groups'], queryFn: () => call(api.GET('/projects/{projectId}/groups', { params: { path: { projectId: pid } } })) })
  const put = async (g: S['GroupMember'], next: S['ProjectRole']) => {
    try { await call(api.PUT('/projects/{projectId}/groups/{group}', { ...path(g.name), body: { role: next } })); toast(`Members of ${g.name} are now ${word(next).toLowerCase()}.`) } catch (x) { toast(message(x), true) }
    await qc.invalidateQueries()
  }
  return (
    <Card><CardHead title="Directory groups" hint="Everyone in a group has its role. Someone with several roles here has the highest." action={edit && <Button size="sm" variant="outline" onClick={() => { setName(''); setAdd(true) }}><Users aria-hidden />Add group</Button>} />
      <Load q={q}>{(list) => !list.length ? <Empty icon={<Users />} title="No group has a role here">{edit ? 'Add a group from the company directory to give all its members a role.' : undefined}</Empty> : <Table label="Directory groups"><thead><tr><Th>Group</Th><Th>Role</Th><Th><span className="sr-only">Remove</span></Th></tr></thead><tbody>{list.map((g) => <tr key={g.groupId}><Td><span className="font-medium">{g.name}</span><Mono className="block text-xs break-all text-muted">{g.dn}</Mono></Td>
        <Td>{edit ? <Select aria-label={`Role of group ${g.name}`} className="w-44" value={g.role} onChange={(e) => put(g, e.target.value as S['ProjectRole'])}>{roles.map((r) => <option key={r} value={r}>{word(r)}</option>)}</Select> : word(g.role)}</Td>
        <Td className="text-right">{edit && <Confirm title={`Remove group ${g.name}?`} text={<p>Its members lose this role at once. Those who are members here themselves keep their own role.</p>} action="Remove" danger trigger={(o) => <Button size="sm" variant="outline" onClick={o} aria-label={`Remove group ${g.name}`}>Remove</Button>} run={async () => { await call(api.DELETE('/projects/{projectId}/groups/{group}', path(g.name))); toast(`${g.name} was removed.`); await qc.invalidateQueries() }} />}</Td></tr>)}</tbody></Table>}</Load>
      <Dialog open={add} onOpenChange={setAdd} title="Add group"><form className="space-y-4" onSubmit={async (e) => { e.preventDefault(); if (await s.save(() => call(api.PUT('/projects/{projectId}/groups/{group}', { ...path(name.trim()), body: { role } })), `${name.trim()} was added.`)) { setAdd(false); await qc.invalidateQueries() } }}>
        <Field label="Group" required hint="Its name in the company directory">{(a) => <Input {...a} maxLength={256} autoCapitalize="none" spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <Field label="Role">{(a) => <Select {...a} value={role} onChange={(e) => setRole(e.target.value as S['ProjectRole'])}>{roles.map((r) => <option key={r} value={r}>{word(r)}</option>)}</Select>}</Field>
        <Alert>Its members get the role from their next request. Who joins or leaves the group in the directory counts from their next sign-in, or within an hour.</Alert>
        <FormError error={s.error} /><Actions><Button variant="outline" onClick={() => setAdd(false)}>Cancel</Button><Button type="submit" busy={s.busy}>Add</Button></Actions></form></Dialog>
    </Card>
  )
}

function Policies({ edit }: { edit: boolean }) {
  const { pid } = useProject()
  const params = { path: { projectId: pid } }
  const q = useQuery({ queryKey: ['p', pid, 'policy'], queryFn: () => call(api.GET('/projects/{projectId}/settings/policy', { params })) })
  return <Card><CardHead title="Risk policy" hint="A project can only be stricter than the platform" /><Load q={q}>{(d) => <ProjectPolicyForm key={JSON.stringify(d)} d={d} edit={edit} />}</Load></Card>
}

function ProjectPolicyForm({ d, edit }: { d: S['ProjectPolicy']; edit: boolean }) {
  const { pid } = useProject()
  const params = { path: { projectId: pid } }
  const [own, setOwn] = useState(!!d.project)
  const [p, set] = useState(d.project ?? d.platform)
  const s = useSave(['p', pid])
  return (
    <form className="space-y-5 p-5" onSubmit={(e) => { e.preventDefault(); void s.save(() => own ? call(api.PUT('/projects/{projectId}/settings/policy', { params, body: p })) : call(api.DELETE('/projects/{projectId}/settings/policy', { params })), 'The policy was saved.') }}>
      <fieldset disabled={!edit} className="space-y-5"><Check label="This project has its own, stricter policy" checked={own} onChange={(e) => setOwn(e.target.checked)} /><PolicyFields p={own ? p : d.platform} set={set} disabled={!own} platform={d.platform} /></fieldset>
      <FormError error={s.error} />{edit && <Actions><Button type="submit" busy={s.busy}>Save</Button></Actions>}
    </form>
  )
}

const events: [S['NotificationEvent'], string][] = [['risk_submitted', 'A risk waits for validation'], ['risk_validated', 'A risk was validated'], ['risk_rejected', 'A risk was rejected or revoked'], ['risk_expiring', 'An acceptance expires in 30 or 7 days'], ['image_blocked', 'An image is newly blocked']]

function Notifications({ edit }: { edit: boolean }) {
  const { pid } = useProject()
  const q = useQuery({ queryKey: ['p', pid, 'notifications'], queryFn: () => call(api.GET('/projects/{projectId}/settings/notifications', { params: { path: { projectId: pid } } })) })
  return <Card className="max-w-2xl"><CardHead title="Notifications" /><Load q={q}>{(d) => <NotificationsForm key={JSON.stringify(d)} d={d} edit={edit} />}</Load></Card>
}

function NotificationsForm({ d, edit }: { d: S['Notifications']; edit: boolean }) {
  const { pid } = useProject()
  const [emails, setEmails] = useState(d.emails.join('\n'))
  const [on, setOn] = useState(new Set(d.events))
  const [hook, setHook] = useState('')
  const [drop, setDrop] = useState(false)
  const s = useSave(['p', pid, 'notifications'])
  return (
    <form className="space-y-5 p-5" onSubmit={(e) => { e.preventDefault(); void s.save(() => call(api.PUT('/projects/{projectId}/settings/notifications', { params: { path: { projectId: pid } }, body: { emails: lines(emails), events: [...on], ...(drop ? { webhook: '' } : hook ? { webhook: hook } : {}) } })), 'The notifications were saved.') }}>
      <fieldset disabled={!edit} className="space-y-5">
        <Field label="Email addresses" hint="One per line, at most 20">{(a) => <Textarea {...a} value={emails} onChange={(e) => setEmails(e.target.value)} />}</Field>
        <Field label="Webhook" hint={d.hasWebhook ? 'One is set. It is never shown; a new one replaces it.' : 'An https URL. It is stored encrypted and never shown again.'}>{(a) => <Input {...a} type="url" maxLength={2000} autoComplete="off" placeholder={d.hasWebhook ? 'Leave empty to keep it' : 'https://'} disabled={drop} value={hook} onChange={(e) => setHook(e.target.value)} />}</Field>
        {d.hasWebhook && <Check label="Remove the webhook" checked={drop} onChange={(e) => setDrop(e.target.checked)} />}
        <fieldset className="space-y-3"><legend className="mb-2 text-sm font-medium">Send when</legend>{events.map(([k, t]) => <Check key={k} label={t} checked={on.has(k)} onChange={() => setOn((o) => { const n = new Set(o); if (!n.delete(k)) n.add(k); return n })} />)}</fieldset>
      </fieldset>
      <FormError error={s.error} />{edit && <Actions><Button type="submit" busy={s.busy}>Save</Button></Actions>}
    </form>
  )
}
