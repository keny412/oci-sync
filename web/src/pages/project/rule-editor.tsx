// SPDX-License-Identifier: Apache-2.0

import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Dices, RefreshCw } from 'lucide-react'
import { type ReactNode, useEffect, useMemo, useState } from 'react'
import { useNavigate, useParams } from 'react-router'
import { FormError, Load, Page, When } from '@/components/app/common'
import { useDebounced } from '@/components/app/search'
import { Button } from '@/components/ui/button'
import { Check, Choice, Field, Input, Select, Textarea } from '@/components/ui/form'
import { useToast } from '@/components/ui/overlay'
import { Alert, Badge, Card, CardHead, Empty, Facts, Mono } from '@/components/ui/surface'
import { api, ApiError, call, message, type S } from '@/lib/api'
import { lines, plural, utc } from '@/lib/format'
import { word } from '@/lib/risk'
import { useProject } from '@/lib/session'

type Preset = 'daily' | 'every6h' | 'weekly' | 'custom'

export function RuleEditor() {
  const { pid } = useProject()
  const { id } = useParams()
  const regs = useQuery({ queryKey: ['p', pid, 'registries'], queryFn: () => call(api.GET('/projects/{projectId}/registries', { params: { path: { projectId: pid } } })) })
  const rule = useQuery({ queryKey: ['p', pid, 'rule', id], enabled: !!id, staleTime: Infinity, queryFn: () => call(api.GET('/projects/{projectId}/rules/{ruleId}', { params: { path: { projectId: pid, ruleId: id! } } })) })
  return <Load q={regs}>{(list) => id ? <Load q={rule}>{(r) => <Editor key={r.version} regs={list} rule={r} />}</Load> : <Editor regs={list} />}</Load>
}

function Editor({ regs, rule }: { regs: S['RegistryChoice'][]; rule?: S['Rule'] }) {
  const { pid } = useProject()
  const go = useNavigate()
  const qc = useQueryClient()
  const toast = useToast()
  const f = rule?.spec.filter
  const [registryId, setRegistry] = useState(rule?.spec.registryId ?? regs[0]?.id ?? '')
  const [repository, setRepo] = useState(rule?.spec.repository ?? '')
  const [regex, setRegex] = useState(rule?.spec.repositoryRegex ?? false)
  const [include, setInclude] = useState(f?.include?.join('\n') ?? '')
  const [exclude, setExclude] = useState(f?.exclude?.join('\n') ?? '')
  const [semver, setSemver] = useState(f?.semver ?? '')
  const [latest, setLatest] = useState(f?.latestN ? String(f.latestN) : '')
  const [age, setAge] = useState(f?.maxAgeDays ? String(f.maxAgeDays) : '')
  const [archs, setArchs] = useState(f?.architectures?.join('\n') ?? '')
  const [pins, setPins] = useState(f?.pins?.map((p) => `${p.tag} ${p.digest}`).join('\n') ?? '')
  const [cron, setCron] = useState(rule?.spec.cron ?? '')
  const [preset, setPreset] = useState<Preset>(rule ? 'custom' : 'daily')
  const [roll, setRoll] = useState(0)
  const [enabled, setEnabled] = useState(rule?.spec.enabled ?? true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>()
  const reg = regs.find((r) => r.id === registryId)

  const filter = useMemo<S['Filter']>(() => {
    const o: S['Filter'] = {}
    if (lines(include).length) o.include = lines(include)
    if (lines(exclude).length) o.exclude = lines(exclude)
    if (semver.trim()) o.semver = semver.trim()
    if (+latest > 0) o.latestN = +latest
    if (+age > 0) o.maxAgeDays = +age
    if (lines(archs).length) o.architectures = lines(archs)
    if (lines(pins).length) o.pins = lines(pins).map((l) => { const [tag, digest = ''] = l.split(/[\s@]+/); return { tag, digest } })
    return o
  }, [include, exclude, semver, latest, age, archs, pins])

  const body = useMemo(() => ({ registryId, repository: repository.trim(), repositoryRegex: regex, filter }), [registryId, repository, regex, filter])
  const key = useDebounced(JSON.stringify(body), 500)
  const ready = !!body.registryId && !!body.repository
  // A preview makes the builder list the tags upstream, so there is none while a
  // repository is being typed. Working on the tags asks for it, for this source only.
  const source = JSON.stringify([registryId, body.repository, regex])
  const [wanted, setWanted] = useState(rule ? source : '')
  const armed = wanted === source
  const preview = useQuery({
    queryKey: ['p', pid, 'preview', key], enabled: ready && armed && key === JSON.stringify(body), retry: false, placeholderData: (d) => d,
    refetchInterval: (q) => (q.state.data?.refreshing ? 1500 : false), queryFn: () => call(api.POST('/projects/{projectId}/rules/preview', { params: { path: { projectId: pid } }, body: JSON.parse(key) as S['PreviewRequest'] })),
  })
  const where = useDebounced(JSON.stringify([registryId, body.repository]), 400)
  const proposal = useQuery({
    queryKey: ['p', pid, 'proposal', where, preset, roll], enabled: preset !== 'custom' && ready && where === JSON.stringify([registryId, body.repository]), retry: false,
    queryFn: () => call(api.GET('/projects/{projectId}/schedule/proposal', { params: { path: { projectId: pid }, query: { registryId, repository: body.repository, preset: preset as 'daily', roll } } })),
  })
  useEffect(() => { if (preset !== 'custom' && proposal.data) setCron(proposal.data.cron) }, [preset, proposal.data])
  const cronText = useDebounced(cron.trim(), 400)
  const described = useQuery({ queryKey: ['p', pid, 'cron', cronText], enabled: !!cronText, retry: false, queryFn: () => call(api.GET('/projects/{projectId}/schedule/description', { params: { path: { projectId: pid }, query: { cron: cronText } } })) })
  const refresh = async () => { setWanted(source); try { await call(api.GET('/projects/{projectId}/registries/{registryId}/tags', { params: { path: { projectId: pid, registryId }, query: { repository: body.repository, refresh: true } } })); await preview.refetch() } catch (e) { toast(message(e), true) } }
  // The preview must be about exactly what would be saved.
  const p = armed && preview.data && key === JSON.stringify(body) && !preview.isPlaceholderData ? preview.data : undefined
  const none = p?.state === 'ok' && p.matchedCount === 0
  const save = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setError(undefined)
    try {
      const spec = { ...body, cron: cron.trim(), enabled }
      const r = rule ? await call(api.PUT('/projects/{projectId}/rules/{ruleId}', { params: { path: { projectId: pid, ruleId: rule.id } }, body: { spec, version: rule.version } }))
        : await call(api.POST('/projects/{projectId}/rules', { params: { path: { projectId: pid } }, body: spec }))
      toast('The rule was saved.')
      await qc.invalidateQueries({ queryKey: ['p', pid] })
      go(`/p/${pid}/rules/${r.id}`)
    } catch (x) { setError(x) } finally { setBusy(false) }
  }
  if (!regs.length && !rule) return <Page title="New rule"><Card><Empty title="This project allows no source registry yet">A project owner can allow one in Project settings.</Empty></Card></Page>
  return (
    <Page title={rule ? 'Edit rule' : 'New rule'}>
      <form onSubmit={save} className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,26rem)]">
        <div className="space-y-5">
          <Section n={1} title="Source registry"><Field label="Registry" required>{(a) => <Select {...a} value={registryId} onChange={(e) => setRegistry(e.target.value)}>{!reg && rule && <option value={registryId}>{rule.registryName} (not allowed)</option>}{regs.map((r) => <option key={r.id} value={r.id}>{r.name}, {word(r.type)}</option>)}</Select>}</Field></Section>
          <Section n={2} title={reg?.type === 'helm' ? 'Chart' : 'Image'}>
            <Field label={regex ? 'Repository pattern' : reg?.type === 'helm' ? 'Chart name' : 'Repository'} required hint={regex ? 'RE2, matches whole names. The registry must be able to list its repositories.' : reg?.type === 'helm' ? 'For example ingress-nginx' : 'For example library/nginx, without a tag'}>{(a) => <Input {...a} className="font-mono" maxLength={512} autoCapitalize="none" spellCheck={false} value={repository} onChange={(e) => setRepo(e.target.value)} />}</Field>
            <Check label="Advanced: the repository is a regular expression" checked={regex} onChange={(e) => setRegex(e.target.checked)} />
          </Section>
          <Section n={3} title="Tags" onFocus={() => setWanted(source)}>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Include" hint="RE2, one per line. Empty includes every tag.">{(a) => <Textarea {...a} className="font-mono" spellCheck={false} value={include} onChange={(e) => setInclude(e.target.value)} />}</Field>
              <Field label="Exclude" hint="RE2, one per line">{(a) => <Textarea {...a} className="font-mono" spellCheck={false} value={exclude} onChange={(e) => setExclude(e.target.value)} />}</Field>
              <Field label="Semantic version range" hint="For example >=1.25 <2">{(a) => <Input {...a} className="font-mono" maxLength={256} spellCheck={false} value={semver} onChange={(e) => setSemver(e.target.value)} />}</Field>
              <div className="grid grid-cols-2 gap-4"><Field label="Latest N" hint="Empty: all">{(a) => <Input {...a} type="number" inputMode="numeric" min={0} max={1000} value={latest} onChange={(e) => setLatest(e.target.value)} />}</Field><Field label="Max age (days)" hint="Checked at each run">{(a) => <Input {...a} type="number" inputMode="numeric" min={0} max={3650} value={age} onChange={(e) => setAge(e.target.value)} />}</Field></div>
              <Field label="Architectures" hint="One per line, such as linux/amd64. Empty keeps the whole index.">{(a) => <Textarea {...a} className="font-mono" spellCheck={false} value={archs} onChange={(e) => setArchs(e.target.value)} />}</Field>
              <Field label="Pinned digests" hint="One per line: tag sha256:…">{(a) => <Textarea {...a} className="font-mono" spellCheck={false} value={pins} onChange={(e) => setPins(e.target.value)} />}</Field>
            </div>
            {p && p.suggestions.length > 0 && !include && <div className="space-y-2"><p className="text-sm font-medium">Suggested patterns</p><ul className="flex flex-wrap gap-2">{p.suggestions.map((s) => <li key={s.pattern}><Button size="sm" variant="outline" className="h-auto py-1.5 font-mono whitespace-normal break-all" onClick={() => setInclude(s.pattern)}>{s.pattern}<span className="font-sans text-xs text-muted">{plural(s.count, 'tag')}, such as {s.example}</span></Button></li>)}</ul></div>}
          </Section>
          <Section n={4} title="Schedule">
            <Choice legend="How often" value={preset} onChange={setPreset} options={[{ value: 'daily', label: 'Daily' }, { value: 'every6h', label: 'Every 6 h' }, { value: 'weekly', label: 'Weekly' }, { value: 'custom', label: 'Custom' }]} />
            <div className="flex flex-wrap items-end gap-3"><Field className="min-w-0 flex-1" label="Cron (UTC)" required error={described.error ? message(described.error) : undefined}>{(a) => <Input {...a} className="font-mono" maxLength={200} spellCheck={false} value={cron} readOnly={preset !== 'custom'} onChange={(e) => setCron(e.target.value)} />}</Field>
              {preset !== 'custom' && <Button variant="outline" disabled={!ready} onClick={() => setRoll(1 + Math.floor(Math.random() * 999_999))}><Dices aria-hidden />Randomize</Button>}</div>
            {described.data && !described.error && <div className="text-sm" aria-live="polite"><p className="font-medium">{described.data.description}</p><p className="text-muted">Next: {described.data.nextRuns.map(utc).join(', ')}</p></div>}
            {proposal.error && <Alert tone="warn">{message(proposal.error)}</Alert>}
            <Check label="Enabled" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          </Section>
        </div>
        <div className="space-y-5 xl:sticky xl:top-20">
          <Preview p={p} busy={preview.isFetching} error={armed ? preview.error : null} ready={ready} armed={armed} refresh={refresh} />
          <FormError error={error} />
          {error instanceof ApiError && error.code === 'stale' && <Button variant="outline" onClick={() => qc.invalidateQueries({ queryKey: ['p', pid, 'rule'] })}>Load the current version</Button>}
          {none && p && <Alert tone="error">{p.tagCount ? 'The filter matches none of the cached tags, so the rule cannot be saved.' : 'The registry lists no tags for this name, so the rule cannot be saved.'}</Alert>}
          <div className="flex gap-2"><Button type="submit" className="flex-1" busy={busy} disabled={!ready || !cron.trim() || none}>Save rule</Button><Button variant="outline" onClick={() => go(-1)}>Cancel</Button></div>
        </div>
      </form>
    </Page>
  )
}

function Section({ n, title, onFocus, children }: { n: number; title: string; onFocus?: () => void; children: ReactNode }) {
  return <Card><CardHead title={<span className="flex items-center gap-3"><span className="grid size-6 place-items-center rounded-full bg-accent text-xs text-on-accent" aria-hidden>{n}</span>{title}</span>} /><div className="space-y-4 p-5" onFocus={onFocus}>{children}</div></Card>
}

function Preview({ p, busy, error, ready, armed, refresh }: { p?: S['Preview']; busy: boolean; error: unknown; ready: boolean; armed: boolean; refresh: () => void }) {
  const [tab, setTab] = useState<'matched' | 'excluded' | 'ignored'>('matched')
  return (
    <Card><CardHead title="Live preview" action={<Button size="sm" variant="ghost" disabled={!ready || p?.refreshing} onClick={refresh}><RefreshCw className={busy || p?.refreshing ? 'animate-spin' : ''} aria-hidden />Refresh tags</Button>} />
      <div className="space-y-4 p-5" aria-live="polite" aria-busy={busy}>
        {!ready ? <p className="text-sm text-muted">Choose a registry and an image.</p> : !armed ? <p className="text-sm text-muted">The tags are fetched when you start step 3.</p> : error ? <Alert tone="error">{message(error)}</Alert> : !p ? <p className="text-sm text-muted">Evaluating…</p> : <>
          <Facts items={[['Target', <Mono key="t" className="break-all">{p.target}</Mono>], ['Sign-in', word(p.auth)], ['Tags', String(p.tagCount)], ['Tag list', p.cachedAt ? <When key="c" at={p.cachedAt} /> : 'not cached']]} />
          {p.refreshing && <Alert>Fetching the tags…</Alert>}
          {p.state === 'uncached' && !p.refreshing && <Alert>The tags are not cached yet. The rule can be saved; they are resolved at the first run.</Alert>}
          {(p.state === 'not_found' || p.state === 'denied' || p.state === 'error') && <Alert tone="error">{p.message}</Alert>}
          {p.state === 'ok' && <>
            {p.message && <Alert tone="warn">{p.message}</Alert>}
            {p.repositories.length > 0 && <p className="text-sm text-muted">{plural(p.repositories.length, 'repository', 'repositories')} match: {p.repositories.slice(0, 5).join(', ')}{p.repositories.length > 5 && '…'}</p>}
            <Choice hideLegend legend="Which tags to show" value={tab} onChange={setTab} options={[{ value: 'matched', label: `Matched ${p.matchedCount}` }, { value: 'excluded', label: `Excluded ${p.excludedCount}` }, { value: 'ignored', label: `Ignored ${p.ignoredCount}` }]} />
            <ul className="max-h-72 space-y-1 overflow-y-auto" tabIndex={0} aria-label={`Tags: ${tab}`}>{p[tab].map((t) => <li key={t.repository + t.tag} className="flex flex-wrap items-baseline gap-x-2 text-sm"><Mono className="break-all">{p.repositories.length > 1 ? `${t.repository}:` : ''}{t.tag}</Mono>{t.reason && <span className="text-xs text-muted">{t.reason}</span>}{t.digest && <Badge>Pinned</Badge>}</li>)}{!p[tab].length && <li className="text-sm text-muted">None</li>}</ul>
            {p.agePending && <p className="text-xs text-muted">The maximum age is checked at each run, so fewer tags may be brought in.</p>}
          </>}
        </>}
      </div>
    </Card>
  )
}
