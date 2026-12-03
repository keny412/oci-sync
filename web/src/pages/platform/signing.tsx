// SPDX-License-Identifier: Apache-2.0

import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, KeyRound, Pencil, Plus, ShieldCheck } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Confirm, FormError, Load, Page, Status, When } from '@/components/app/common'
import { Button } from '@/components/ui/button'
import { Check, Field, Input, Select, Textarea } from '@/components/ui/form'
import { Actions, Dialog, Menu, MenuContent, MenuItem, MenuTrigger, useToast } from '@/components/ui/overlay'
import { Alert, Badge, Card, CardHead, Empty, Mono, Table, Td, Th } from '@/components/ui/surface'
import { api, call, settle, type S } from '@/lib/api'
import { lines, plural, utc } from '@/lib/format'
import { word } from '@/lib/risk'
import { useSave } from '../project/settings'

export function Signing() {
  const [add, setAdd] = useState(false)
  const keys = useQuery({ queryKey: ['platform', 'keys'], refetchInterval: 15_000, queryFn: () => call(api.GET('/platform/signing-keys')) })
  const policies = useQuery({ queryKey: ['platform', 'trust'], queryFn: () => call(api.GET('/platform/trust-policies')) })
  const sign = useQuery({ queryKey: ['platform', 'signing'], queryFn: () => call(api.GET('/platform/signing')) })
  const [edit, setEdit] = useState<S['TrustPolicy'] | 'new' | null>(null)
  const qc = useQueryClient()
  const toast = useToast()
  const reload = () => qc.invalidateQueries({ queryKey: ['platform'] })
  const active = keys.data?.find((k) => k.state === 'active')
  return (
    <Page title="Signing and trust" hint="Our keys sign what passes the gate. Trust policies decide which upstream signatures are required." action={!!keys.data?.length && <Menu><MenuTrigger asChild><Button variant="outline"><Download aria-hidden />Export for the cluster</Button></MenuTrigger><MenuContent label="Export for the cluster">{([['kyverno', 'Kyverno policy', 'yaml'], ['ratify', 'Ratify resources', 'yaml'], ['notation', 'Notation trust policy', 'json.txt']] as const).map(([f, t, x]) => <MenuItem key={f} asChild><a href={`/api/v1/platform/trust-export/${f}`} download={`oci-sync-${f}.${x}`}>{t}</a></MenuItem>)}</MenuContent></Menu>}>
      {sign.data && !sign.data.enabled && <Alert tone="warn" title="Signing is off">What passes the gate is pushed without our signature. A cluster that requires it refuses these images.</Alert>}
      {keys.data && sign.data?.enabled && !active && <Alert tone="error" title="No signing key is active">Nothing can be pushed until one is, or until signing is turned off.</Alert>}
      {keys.data?.filter((k) => k.state !== 'verify_only' && k.expiresSoon).map((k) => <Alert key={k.id} tone="warn">{k.name} expires on {utc(k.validUntil)}. Add a new key and activate it before then.</Alert>)}
      <Card><CardHead title="Signing" hint="The scan, the gate and trust policies apply either way" /><Load q={sign} rows={1}>{(d) => <div className="flex flex-wrap items-center justify-between gap-3 p-5"><p className="flex items-center gap-2 text-sm">{d.enabled ? <><Badge tone="good">On</Badge>Images are signed before they are pushed.</> : <><Badge tone="medium">Off</Badge>Images are pushed unsigned.</>}</p>
        <Confirm title={d.enabled ? 'Turn signing off?' : 'Turn signing on?'} danger={d.enabled} action={d.enabled ? 'Turn off' : 'Turn on'} text={d.enabled ? <><p>Images that pass the gate are pushed without a signature, in every project. Nothing proves any more that they came through it.</p><p>Clusters that require our signature refuse them. Signatures that exist stay.</p></> : <p>{active ? 'New images are signed again. Those pushed without a signature go through the gate and are signed at their next run, if a rule still selects them.' : 'No signing key is active, so nothing can be pushed until one is.'}</p>}
          trigger={(o) => <Button size="sm" variant="outline" onClick={o}>{d.enabled ? 'Turn signing off' : 'Turn signing on'}</Button>} run={async () => { await call(api.PUT('/platform/signing', { body: { enabled: !d.enabled } })); toast(d.enabled ? 'Signing is off.' : 'Signing is on.'); await reload() }} /></div>}</Load></Card>
      <Card><CardHead title="Signing keys" hint="The private key never leaves its key service" action={<Button size="sm" onClick={() => setAdd(true)}><Plus aria-hidden />Add key</Button>} />
        <Load q={keys}>{(list) => !list.length ? <Empty icon={<KeyRound />} title="No signing keys yet" /> : <Table label="Signing keys"><thead><tr><Th>Key</Th><Th>State</Th><Th>Where</Th><Th>Valid until</Th><Th>Signed</Th><Th><span className="sr-only">Actions</span></Th></tr></thead><tbody>{list.map((k) => <tr key={k.id}><Td><span className="font-medium">{k.name}</span><span className="block text-xs break-all text-muted">{k.subject}</span></Td><Td><Status s={k.state} /></Td><Td>{word(k.source)}<Mono className="block break-all text-muted">{k.ref}</Mono></Td><Td className="whitespace-nowrap">{utc(k.validUntil)}{k.expiresSoon && <Badge tone="high" className="ml-1">Soon</Badge>}</Td><Td>{plural(k.signed, 'image')}{k.state === 'verify_only' && k.pending > 0 && <span className="block text-xs text-muted">{k.pending} not signed again yet</span>}</Td>
          <Td className="text-right whitespace-nowrap"><span className="inline-flex gap-2">{k.state === 'staged' && <Confirm title={`Activate ${k.name}?`} text={<><p>{active ? `${active.name} becomes verify-only. ` : ''}Everything in the internal registry is signed again with the new key, without pulling.</p><p>Make sure the cluster already trusts it: export the trust policy first.</p></>} action="Activate" trigger={(o) => <Button size="sm" onClick={o} aria-label={`Activate ${k.name}`}>Activate</Button>} run={async () => { await call(api.POST('/platform/signing-keys/{keyId}/activate', { params: { path: { keyId: k.id } } })); toast(`${k.name} is now active.`); await reload() }} />}
            {k.state !== 'active' && <Confirm title={`Delete ${k.name}?`} text={<p>The key service keeps the key itself. Export the trust policy again afterwards.</p>} action="Delete" danger trigger={(o) => <Button size="sm" variant="outline" disabled={k.pending > 0} title={k.pending > 0 ? 'Images still rely on it' : undefined} onClick={o} aria-label={`Delete ${k.name}`}>Delete</Button>} run={async () => { await call(api.DELETE('/platform/signing-keys/{keyId}', { params: { path: { keyId: k.id } } })); toast(`${k.name} was deleted.`); await reload() }} />}</span></Td></tr>)}</tbody></Table>}</Load></Card>
      <Card><CardHead title="Trust policies" hint="Checked on what upstream published, before anything is pushed" action={<Button size="sm" onClick={() => setEdit('new')}><Plus aria-hidden />Add policy</Button>} />
        <Load q={policies}>{(list) => !list.length ? <Empty icon={<ShieldCheck />} title="No trust policies yet">Without one, upstream signatures are carried over but not required.</Empty> : <Table label="Trust policies"><thead><tr><Th>Policy</Th><Th>Method</Th><Th>Scope</Th><Th>Enforcement</Th><Th>Tested</Th><Th><span className="sr-only">Actions</span></Th></tr></thead><tbody>{list.map((p) => <tr key={p.id}><Td className="font-medium">{p.name} {!p.enabled && <Badge>Disabled</Badge>}</Td><Td>{word(p.spec.method)}</Td><Td><Mono className="break-all">{p.spec.scope}</Mono></Td><Td>{p.spec.enforcement === 'required' ? <Badge tone="info">Required</Badge> : <Badge>Audit</Badge>}</Td><Td><When at={p.testedAt} /></Td>
          <Td className="text-right"><span className="inline-flex gap-1"><Button size="icon" variant="ghost" aria-label={`Edit ${p.name}`} onClick={() => setEdit(p)}><Pencil /></Button><Confirm title={`Delete ${p.name}?`} text={<p>Its signatures are no longer checked.</p>} action="Delete" danger trigger={(o) => <Button size="sm" variant="outline" onClick={o} aria-label={`Delete ${p.name}`}>Delete</Button>} run={async () => { await call(api.DELETE('/platform/trust-policies/{policyId}', { params: { path: { policyId: p.id } } })); toast(`${p.name} was deleted.`); await reload() }} /></span></Td></tr>)}</tbody></Table>}</Load></Card>
      {add && <KeyDialog close={() => setAdd(false)} />}
      {edit && <TrustDialog policy={edit === 'new' ? undefined : edit} close={() => setEdit(null)} />}
    </Page>
  )
}

/** Runs a server-side test and keeps its result until something changes. */
function useTest<T extends { id: string; status: string }>() {
  const [test, set] = useState<T | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>()
  const abort = useRef(new AbortController())
  useEffect(() => { const a = new AbortController(); abort.current = a; return () => a.abort() }, [])
  const run = async (start: () => Promise<T>, get: (id: string) => Promise<T>) => {
    setBusy(true); set(null); setError(undefined)
    try { const t = await start(); set(await settle(() => get(t.id), abort.current.signal)) } catch (e) { if (!abort.current.signal.aborted) setError(e) } finally { setBusy(false) }
  }
  return { test, busy, error, run, reset: () => set(null), passed: test?.status === 'passed' }
}

const refs: Record<S['SigningSource'], string> = { vault: 'mount/key or mount/key@version', pkcs11: 'token label/key label', awskms: 'arn:aws:kms:region:account:key/…', azurekv: 'https://name.vault.azure.net/keys/name/version' }

function KeyDialog({ close }: { close: () => void }) {
  const [f, set] = useState({ name: '', source: 'vault' as S['SigningSource'], ref: '', chain: '', activate: false })
  const t = useTest<S['SigningTest']>()
  const s = useSave(['platform'])
  const put = (p: Partial<typeof f>) => { set((x) => ({ ...x, ...p })); if (p.source || p.ref !== undefined || p.chain !== undefined) t.reset() }
  return (
    <Dialog open onOpenChange={(o) => !o && close()} wide title="Add signing key" description="For Notation. Its validity is that of the certificate chain.">
      <form className="space-y-5" onSubmit={async (e) => { e.preventDefault(); if (await s.save(() => call(api.POST('/platform/signing-keys', { body: { testId: t.test!.id, name: f.name.trim(), activate: f.activate } })), 'The key was added.')) close() }}>
        <div className="grid gap-4 sm:grid-cols-2"><Field label="Name" required>{(a) => <Input {...a} maxLength={64} value={f.name} onChange={(e) => put({ name: e.target.value })} />}</Field><Field label="Key source">{(a) => <Select {...a} value={f.source} onChange={(e) => put({ source: e.target.value as S['SigningSource'] })}>{(Object.keys(refs) as S['SigningSource'][]).map((x) => <option key={x} value={x}>{word(x)}</option>)}</Select>}</Field></div>
        <Field label="Key reference" required hint={refs[f.source]}>{(a) => <Input {...a} className="font-mono" maxLength={512} autoCapitalize="none" spellCheck={false} value={f.ref} onChange={(e) => put({ ref: e.target.value })} />}</Field>
        <Field label="Certificate chain (PEM)" required hint="Leaf first, then every issuer up to the root. Never a private key.">{(a) => <Textarea {...a} className="min-h-40 font-mono text-xs" spellCheck={false} maxLength={65536} value={f.chain} onChange={(e) => put({ chain: e.target.value })} />}</Field>
        <Check label="Activate it now" hint="Otherwise it is staged, so that the cluster can learn to trust it first" checked={f.activate} onChange={(e) => put({ activate: e.target.checked })} />
        <TestBox title="Test signing" hint="Signs something worthless, and checks it against the certificate" busy={t.busy} disabled={!f.ref || !f.chain} run={() => t.run(() => call(api.POST('/platform/signing-tests', { body: { source: f.source, ref: f.ref.trim(), chain: f.chain } })), (testId) => call(api.GET('/platform/signing-tests/{testId}', { params: { path: { testId } } })))}>
          {!!t.error && <FormError error={t.error} />}{t.test && <Alert tone={t.passed ? 'good' : 'error'}>{t.passed ? 'The key signs, and matches the certificate.' : t.test.message}</Alert>}</TestBox>
        <FormError error={s.error} /><Actions><Button variant="outline" onClick={close}>Cancel</Button><Button type="submit" busy={s.busy} disabled={!t.passed}>Add key</Button></Actions>
      </form>
    </Dialog>
  )
}

function TestBox({ title, hint, busy, disabled, run, children }: { title: string; hint: string; busy: boolean; disabled?: boolean; run: () => void; children: React.ReactNode }) {
  return <div className="space-y-3 rounded-lg border p-4"><div className="flex flex-wrap items-center justify-between gap-3"><div className="min-w-0"><p className="text-sm font-medium">{title}</p><p className="text-sm text-muted">{hint}</p></div><Button variant="outline" busy={busy} disabled={disabled} onClick={run}>{title}</Button></div><div aria-live="polite" className="space-y-2">{children}</div></div>
}

function TrustDialog({ policy, close }: { policy?: S['TrustPolicy']; close: () => void }) {
  const [name, setName] = useState(policy?.name ?? '')
  const [enabled, setEnabled] = useState(policy?.enabled ?? true)
  const [f, set] = useState<S['TrustSpec']>(policy?.spec ?? { method: 'cosign_key', scope: '', enforcement: 'required' })
  const t = useTest<S['TrustTest']>()
  const s = useSave(['platform'])
  const put = (p: Partial<S['TrustSpec']>) => { set((x) => ({ ...x, ...p })); t.reset() }
  const changed = !policy || JSON.stringify(f) !== JSON.stringify(policy.spec)
  return (
    <Dialog open onOpenChange={(o) => !o && close()} wide title={policy ? `Edit ${policy.name}` : 'Add trust policy'}>
      <form className="space-y-5" onSubmit={async (e) => {
        e.preventDefault()
        if (await s.save(() => policy ? call(api.PUT('/platform/trust-policies/{policyId}', { params: { path: { policyId: policy.id } }, body: { name: name.trim(), enabled, ...(changed && t.test ? { testId: t.test.id } : {}) } })) : call(api.POST('/platform/trust-policies', { body: { name: name.trim(), testId: t.test!.id } })), 'The policy was saved.')) close()
      }}>
        <div className="grid gap-4 sm:grid-cols-2"><Field label="Name" required>{(a) => <Input {...a} maxLength={64} value={name} onChange={(e) => setName(e.target.value)} />}</Field><Field label="Method">{(a) => <Select {...a} value={f.method} onChange={(e) => put({ method: e.target.value as S['TrustSpec']['method'] })}>{['cosign_key', 'cosign_keyless', 'notation'].map((m) => <option key={m} value={m}>{word(m)}</option>)}</Select>}</Field>
          <Field label="Scope" required hint="RE2 that matches the whole name, such as docker\.io/library/.*">{(a) => <Input {...a} className="font-mono" maxLength={512} spellCheck={false} value={f.scope} onChange={(e) => put({ scope: e.target.value })} />}</Field><Field label="Enforcement" hint={f.enforcement === 'required' ? 'Blocks when the signature is missing or invalid' : 'Only records what was found'}>{(a) => <Select {...a} value={f.enforcement} onChange={(e) => put({ enforcement: e.target.value as 'audit' })}><option value="required">Required</option><option value="audit">Audit</option></Select>}</Field></div>
        {f.method === 'cosign_key' && <Field label="Public key (PEM)" required>{(a) => <Textarea {...a} className="font-mono text-xs" spellCheck={false} value={f.publicKey ?? ''} onChange={(e) => put({ publicKey: e.target.value })} />}</Field>}
        {f.method === 'cosign_keyless' && <><div className="grid gap-4 sm:grid-cols-2"><Field label="Identity" required hint="RE2 that matches the whole identity">{(a) => <Input {...a} className="font-mono" maxLength={512} spellCheck={false} value={f.identity ?? ''} onChange={(e) => put({ identity: e.target.value })} />}</Field><Field label="OIDC issuer" required hint="For example https://token.actions.githubusercontent.com">{(a) => <Input {...a} type="url" maxLength={512} value={f.issuer ?? ''} onChange={(e) => put({ issuer: e.target.value })} />}</Field></div><Field label="Sigstore trusted root (JSON)" required hint="trusted_root.json. It is never downloaded, so replace it when Sigstore rotates its keys.">{(a) => <Textarea {...a} className="font-mono text-xs" spellCheck={false} maxLength={262144} value={f.trustedRoot ?? ''} onChange={(e) => put({ trustedRoot: e.target.value })} />}</Field></>}
        {f.method === 'notation' && <><Field label="CA certificates (PEM)" required>{(a) => <Textarea {...a} className="font-mono text-xs" spellCheck={false} maxLength={262144} value={f.ca ?? ''} onChange={(e) => put({ ca: e.target.value })} />}</Field><Field label="Trusted identities" hint="One per line, such as x509.subject: C=US, ST=WA, O=Example. Empty accepts any certificate of the CA.">{(a) => <Textarea {...a} className="font-mono text-xs" spellCheck={false} value={(f.identities ?? []).join('\n')} onChange={(e) => put({ identities: lines(e.target.value).length ? e.target.value.split('\n') : undefined })} />}</Field></>}
        {policy && <Check label="Enabled" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />}
        <TestBox title="Verify sample" hint={changed ? 'Needed before saving. Tries the policy on synced images in its scope.' : 'Nothing changed, so none is needed'} busy={t.busy} disabled={!f.scope} run={() => t.run(() => call(api.POST('/platform/trust-tests', { body: { spec: f, ...(policy ? { policyId: policy.id } : {}) } })), (testId) => call(api.GET('/platform/trust-tests/{testId}', { params: { path: { testId } } })))}>
          {!!t.error && <FormError error={t.error} />}{t.test && <><ul className="space-y-1 text-sm">{t.test.samples.map((x) => <li key={x.image} className="flex flex-wrap items-center gap-2"><Badge tone={x.ok ? 'good' : 'critical'}>{x.ok ? 'Verified' : 'Failed'}</Badge><span className="break-all">{x.image}</span>{!x.ok && <span className="text-muted">{x.detail}</span>}</li>)}</ul><Alert tone={t.passed ? 'good' : 'error'}>{t.passed ? 'The policy works on these images.' : t.test.message || 'The policy does not fit these images.'}</Alert></>}</TestBox>
        <FormError error={s.error} /><Actions><Button variant="outline" onClick={close}>Cancel</Button><Button type="submit" busy={s.busy} disabled={t.busy || (changed && !t.passed)}>Save</Button></Actions>
      </form>
    </Dialog>
  )
}
