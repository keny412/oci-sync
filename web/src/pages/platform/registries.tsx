// SPDX-License-Identifier: Apache-2.0

import { useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, MinusCircle, Pencil, Plus, Server, Trash2, XCircle } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Confirm, FormError, Load, Page, When } from '@/components/app/common'
import { Button } from '@/components/ui/button'
import { Check, Field, Input, Select, Textarea } from '@/components/ui/form'
import { Actions, Dialog, useToast } from '@/components/ui/overlay'
import { Alert, Badge, Card, Empty, Mono, Table, Td, Th } from '@/components/ui/surface'
import { api, call, settle, type S } from '@/lib/api'
import { word } from '@/lib/risk'
import { useSave } from '../project/settings'

export function Registries() {
  const q = useQuery({ queryKey: ['platform', 'registries'], queryFn: () => call(api.GET('/platform/registries')) })
  const [edit, setEdit] = useState<S['Registry'] | 'new' | null>(null)
  const qc = useQueryClient()
  const toast = useToast()
  return (
    <Page title="Source registries" hint="Where images and charts come from. A new one is off for every project until its owner allows it." action={<Button onClick={() => setEdit('new')}><Plus aria-hidden />Add registry</Button>}>
      <Card><Load q={q}>{(list) => !list.length ? <Empty icon={<Server />} title="No source registries yet" action={<Button onClick={() => setEdit('new')}>Add registry</Button>} /> : <Table label="Source registries"><thead><tr><Th>Registry</Th><Th>Address</Th><Th>Sign-in</Th><Th>Limits</Th><Th>Tested</Th><Th><span className="sr-only">Actions</span></Th></tr></thead><tbody>{list.map((r) => <tr key={r.id}>
        <Td><span className="font-medium">{r.name}</span> {!r.enabled && <Badge>Disabled</Badge>}<span className="block text-xs text-muted">{word(r.connection.type)}, pushed under {r.alias}</span></Td><Td><Mono className="break-all">{r.connection.url}</Mono><span className="block text-xs text-muted">{r.connection.direct ? 'direct' : 'through the proxy'}{r.connection.ca && ', own CA'}</span></Td><Td>{word(r.connection.auth)}{r.connection.username && <span className="block text-xs text-muted">{r.connection.username}</span>}</Td><Td className="whitespace-nowrap">{r.rateLimitPerHour ? `${r.rateLimitPerHour} pulls/h` : 'no rate limit'}<span className="block text-xs text-muted">{r.maxParallelPulls} at once</span></Td><Td><When at={r.testedAt} /></Td>
        <Td className="text-right"><span className="inline-flex gap-1"><Button size="icon" variant="ghost" aria-label={`Edit ${r.name}`} onClick={() => setEdit(r)}><Pencil /></Button><Confirm title={`Delete ${r.name}?`} text={<p>It is not possible while sync rules use it.</p>} action="Delete" danger trigger={(o) => <Button size="icon" variant="ghost" aria-label={`Delete ${r.name}`} onClick={o}><Trash2 /></Button>} run={async () => { await call(api.DELETE('/platform/registries/{registryId}', { params: { path: { registryId: r.id } } })); toast(`${r.name} was deleted.`); await qc.invalidateQueries({ queryKey: ['platform'] }) }} /></span></Td></tr>)}</tbody></Table>}</Load></Card>
      {edit && <RegistryDialog reg={edit === 'new' ? undefined : edit} close={() => setEdit(null)} />}
    </Page>
  )
}

const auths: Record<S['RegistryType'], S['RegistryAuth'][]> = { oci: ['anonymous', 'basic', 'token', 'ecr', 'gcp'], helm: ['anonymous', 'basic', 'token'] }

function RegistryDialog({ reg, close }: { reg?: S['Registry']; close: () => void }) {
  const [c, setC] = useState<S['RegistryConnection']>(reg?.connection ?? { type: 'oci', url: '', auth: 'anonymous', direct: false })
  const [name, setName] = useState(reg?.name ?? '')
  const [alias, setAlias] = useState(reg?.alias ?? '')
  const [secret, setSecret] = useState('')
  const [sample, setSample] = useState('')
  const [rate, setRate] = useState(String(reg?.rateLimitPerHour ?? 0))
  const [par, setPar] = useState(String(reg?.maxParallelPulls ?? 3))
  const [enabled, setEnabled] = useState(reg?.enabled ?? true)
  const [ownCA, setOwnCA] = useState(!!reg?.connection.ca)
  const [test, setTest] = useState<S['RegistryTest'] | null>(null)
  const [testing, setTesting] = useState(false)
  const [testError, setTestError] = useState<unknown>()
  const s = useSave(['platform'])
  const abort = useRef(new AbortController())
  useEffect(() => { const a = new AbortController(); abort.current = a; return () => a.abort() }, [])
  // Any change to the connection or the credential needs a new test.
  const put = (p: Partial<S['RegistryConnection']>) => { setC((x) => ({ ...x, ...p })); setTest(null) }
  const changed = !reg || secret !== '' || JSON.stringify(c) !== JSON.stringify(reg.connection)
  const needs = ['basic', 'token', 'gcp'].includes(c.auth)
  const run = async () => {
    setTesting(true); setTest(null); setTestError(undefined)
    try {
      const conn = { ...c, username: ['basic', 'token'].includes(c.auth) ? c.username || undefined : undefined, roleArn: c.auth === 'ecr' ? c.roleArn || undefined : undefined, externalId: c.auth === 'ecr' ? c.externalId || undefined : undefined, ca: ownCA ? c.ca || undefined : undefined, allowPrivate: c.direct && c.allowPrivate ? true : undefined }
      const t = await call(api.POST('/platform/registry-tests', { body: { connection: conn, ...(needs && secret ? { secret } : {}), ...(reg ? { registryId: reg.id } : {}), ...(sample.trim() ? { sampleRepository: sample.trim() } : {}) } }))
      setTest(await settle(() => call(api.GET('/platform/registry-tests/{testId}', { params: { path: { testId: t.id } } })), abort.current.signal))
    } catch (e) { if (!abort.current.signal.aborted) setTestError(e) } finally { setTesting(false) }
  }
  const passed = test?.status === 'passed'
  return (
    <Dialog open onOpenChange={(o) => !o && close()} wide title={reg ? `Edit ${reg.name}` : 'Add registry'}>
      <form className="space-y-5" onSubmit={async (e) => {
        e.preventDefault()
        const limits = { name: name.trim(), rateLimitPerHour: +rate, maxParallelPulls: +par }
        if (await s.save(() => reg ? call(api.PUT('/platform/registries/{registryId}', { params: { path: { registryId: reg.id } }, body: { ...limits, enabled, ...(changed && test ? { testId: test.id } : {}) } })) : call(api.POST('/platform/registries', { body: { ...limits, alias, testId: test!.id } })), 'The registry was saved.')) close()
      }}>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Name" required>{(a) => <Input {...a} maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
          <Field label="Destination alias" required hint={<>Images from here are pushed to <Mono className="break-all">{`<project>/${alias || '<alias>'}/<image>`}</Mono> in the internal registry. {reg ? 'The alias cannot be changed.' : 'The alias cannot be changed later.'}</>}>{(a) => <Input {...a} className="font-mono" disabled={!!reg} maxLength={63} pattern="[a-z0-9]+([._\-][a-z0-9]+)*" autoCapitalize="none" spellCheck={false} placeholder="hub" value={alias} onChange={(e) => setAlias(e.target.value)} />}</Field>
          <Field label="Type">{(a) => <Select {...a} disabled={!!reg} value={c.type} onChange={(e) => put({ type: e.target.value as S['RegistryType'], auth: 'anonymous' })}>{(['oci', 'helm'] as const).map((t) => <option key={t} value={t}>{word(t)}</option>)}</Select>}</Field>
          <Field label={c.type === 'oci' ? 'Host' : 'URL'} required hint={c.type === 'oci' ? 'For example docker.io or quay.io' : 'For example https://charts.example.com/stable'}>{(a) => <Input {...a} className="font-mono" maxLength={512} autoCapitalize="none" spellCheck={false} value={c.url} onChange={(e) => put({ url: e.target.value })} />}</Field>
          <Field label="Authentication">{(a) => <Select {...a} value={c.auth} onChange={(e) => { put({ auth: e.target.value as S['RegistryAuth'] }); setSecret('') }}>{auths[c.type].map((x) => <option key={x} value={x}>{word(x)}</option>)}</Select>}</Field>
          {(c.auth === 'basic' || c.auth === 'token') && <Field label="Username" required={c.auth === 'basic'} hint={c.auth === 'token' ? 'Only if the registry wants one' : undefined}>{(a) => <Input {...a} autoComplete="off" maxLength={256} value={c.username ?? ''} onChange={(e) => put({ username: e.target.value })} />}</Field>}
          {(c.auth === 'basic' || c.auth === 'token') && <Field label={c.auth === 'basic' ? 'Password' : 'Token'} required={!reg?.hasSecret} hint={reg?.hasSecret ? 'One is stored. Leave it empty to keep it, if the address and user stay the same.' : 'Stored encrypted, and never shown again'}>{(a) => <Input {...a} type="password" autoComplete="new-password" maxLength={4000} value={secret} onChange={(e) => { setSecret(e.target.value); setTest(null) }} />}</Field>}
          {c.auth === 'gcp' && <Field className="sm:col-span-2" label="Service account key (JSON)" required={!reg?.hasSecret} hint="Stored encrypted, and never shown again">{(a) => <Textarea {...a} className="font-mono" autoComplete="off" spellCheck={false} maxLength={4000} value={secret} onChange={(e) => { setSecret(e.target.value); setTest(null) }} />}</Field>}
          {c.auth === 'ecr' && <><Field label="IAM role ARN" hint="Empty uses the builder's own identity">{(a) => <Input {...a} className="font-mono" maxLength={600} value={c.roleArn ?? ''} onChange={(e) => put({ roleArn: e.target.value })} />}</Field><Field label="External ID">{(a) => <Input {...a} maxLength={1224} value={c.externalId ?? ''} onChange={(e) => put({ externalId: e.target.value })} />}</Field></>}
          <Field label="Network">{(a) => <Select {...a} value={c.direct ? 'direct' : 'proxy'} onChange={(e) => put({ direct: e.target.value === 'direct', allowPrivate: undefined })}><option value="proxy">Through the platform proxy</option><option value="direct">Direct</option></Select>}</Field>
          <Field label="Sample repository" hint="The test downloads one small blob from it, to learn the CDN hosts">{(a) => <Input {...a} className="font-mono" maxLength={255} autoCapitalize="none" value={sample} onChange={(e) => { setSample(e.target.value); setTest(null) }} />}</Field>
          <Field label="Pulls per hour" hint="0 means no limit">{(a) => <Input {...a} type="number" min={0} max={1000000} required value={rate} onChange={(e) => setRate(e.target.value)} />}</Field>
          <Field label="Parallel pulls">{(a) => <Input {...a} type="number" min={1} max={50} required value={par} onChange={(e) => setPar(e.target.value)} />}</Field>
        </div>
        {c.direct && <Check label="Allow private addresses" hint="For a registry inside your network" checked={!!c.allowPrivate} onChange={(e) => put({ allowPrivate: e.target.checked || undefined })} />}
        <Check label="Custom CA" hint="It replaces the system CAs" checked={ownCA} onChange={(e) => { setOwnCA(e.target.checked); put({ ca: e.target.checked ? c.ca ?? '' : undefined }) }} />
        {ownCA && <Field label="CA certificates (PEM)" required>{(a) => <Textarea {...a} className="font-mono" spellCheck={false} maxLength={65536} value={c.ca ?? ''} onChange={(e) => put({ ca: e.target.value })} />}</Field>}
        {reg && <Check label="Enabled" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />}
        <div className="space-y-3 rounded-lg border p-4"><div className="flex flex-wrap items-center justify-between gap-3"><div><p className="text-sm font-medium">Connection test</p><p className="text-sm text-muted">{changed ? 'Needed before saving' : 'Nothing changed, so none is needed'}</p></div><Button variant="outline" busy={testing} disabled={!c.url.trim()} onClick={run}>Test connection</Button></div>
          <div aria-live="polite" className="space-y-2">{testing && <p className="text-sm">Testing…</p>}{!!testError && <FormError error={testError} />}
            {test && <><ul className="space-y-1.5">{test.steps.map((t) => { const [I, cls] = { passed: [CheckCircle2, 'text-good'], failed: [XCircle, 'text-critical'], skipped: [MinusCircle, 'text-muted'] }[t.status] as [typeof XCircle, string]; return <li key={t.name} className="flex gap-2 text-sm"><I className={`mt-0.5 size-4 shrink-0 ${cls}`} aria-hidden /><span><strong className="font-medium">{t.name}</strong> {t.status}: {t.detail}</span></li> })}</ul>{test.hosts.length > 0 && <p className="text-sm text-muted">Hosts contacted: {test.hosts.join(', ')}</p>}<Alert tone={passed ? 'good' : 'error'}>{passed ? 'The connection works.' : 'The connection does not work.'}</Alert></>}</div></div>
        <FormError error={s.error} />
        <Actions><Button variant="outline" onClick={close}>Cancel</Button><Button type="submit" busy={s.busy} disabled={testing || (changed && !passed)}>Save</Button></Actions>
      </form>
    </Dialog>
  )
}
