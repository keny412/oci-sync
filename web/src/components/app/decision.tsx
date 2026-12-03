// SPDX-License-Identifier: Apache-2.0

import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Check, Field, Textarea } from '@/components/ui/form'
import { Actions, Dialog, useToast } from '@/components/ui/overlay'
import { Alert, Facts } from '@/components/ui/surface'
import { api, ApiError, call, message, type S } from '@/lib/api'
import { each, type Outcome } from '@/lib/bulk'
import { plural } from '@/lib/format'
import { level, maxMonths, word } from '@/lib/risk'
import { Matrix } from './assessment'
import { FormError, Kev, Load, Severity } from './common'

/** Validate or reject one entry. The full assessment is on screen while deciding. */
export function DecisionDialog({ entry, action, close }: { entry: S['RiskEntry']; action: 'validate' | 'reject'; close: () => void }) {
  const [comment, setComment] = useState('')
  const [adjust, setAdjust] = useState(false)
  const [l, setL] = useState(entry.assessment.likelihood)
  const [i, setI] = useState(entry.assessment.impact)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>()
  const qc = useQueryClient()
  const toast = useToast()
  const p = useQuery({ queryKey: ['p', entry.projectId, 'pipeline'], queryFn: () => call(api.GET('/projects/{projectId}/pipeline', { params: { path: { projectId: entry.projectId } } })) })
  const a = entry.assessment
  return (
    <Dialog open onOpenChange={(o) => !o && !busy && close()} wide title={`${action === 'validate' ? 'Validate' : entry.status === 'validated' ? 'Revoke' : 'Reject'} ${entry.vuln}`} description={`${entry.registry}/${entry.repository}, ${entry.package} ${entry.version}`}>
      <Load q={p} rows={4}>{({ policy }) => (
        <form className="space-y-5" onSubmit={async (e) => {
          e.preventDefault(); setBusy(true); setError(undefined)
          try {
            await call(api.POST('/projects/{projectId}/risks/{riskId}/decision', { params: { path: { projectId: entry.projectId, riskId: entry.id } }, body: { action, comment, ...(adjust ? { likelihood: l, impact: i } : {}) } }))
            toast(action === 'validate' ? `${entry.vuln} was validated.` : `${entry.vuln} was rejected.`)
            await qc.invalidateQueries()
            close()
          } catch (x) { setError(x) } finally { setBusy(false) }
        }}>
          <div className="grid gap-6 md:grid-cols-2">
            <Facts items={[['Requested by', entry.requester], ['Exposure', word(a.exposure)], ['Treatment', word(a.treatment)], ['Expires on', a.expiresOn], ['Fixed in', entry.fixed || 'No fix available'], ['Validated by', entry.validators.join(', ') || 'nobody yet'],
              ['Mitigations', a.mitigations || 'None given'], ['Justification', a.justification]]} />
            <div className="space-y-3">
              <Matrix l={adjust ? l : a.likelihood} i={adjust ? i : a.impact} policy={policy} pick={adjust ? (x, y) => { setL(x); setI(y) } : undefined} />
              {action === 'validate' && entry.status === 'pending' && <Check label="Adjust likelihood and impact" hint="Pick a cell. Both versions are kept." checked={adjust} onChange={(e) => setAdjust(e.target.checked)} />}
            </div>
          </div>
          {action === 'validate' && !entry.validators.length && ((entry.kev && policy.secondForKev) || (entry.severity === 'critical' && policy.secondForCritical)) && <Alert tone="warn">Another risk manager must validate it as well before it counts.</Alert>}
          {action === 'validate' && adjust && !maxMonths(level(l * i, policy), policy) && <Alert tone="error">At this level the risk cannot be accepted. Reject it instead.</Alert>}
          <Field label="Comment" required>{(f) => <Textarea {...f} maxLength={4000} value={comment} onChange={(e) => setComment(e.target.value)} />}</Field>
          <FormError error={error} />
          <Actions><Button variant="outline" onClick={close}>Cancel</Button><Button type="submit" busy={busy} variant={action === 'validate' ? 'primary' : 'danger'}>{action === 'validate' ? 'Validate' : entry.status === 'validated' ? 'Revoke' : 'Reject'}</Button></Actions>
        </form>
      )}</Load>
    </Dialog>
  )
}

/** Nobody is signed in, or there is no server. Anything else concerns one entry only. */
const fatal = (e: unknown) => e instanceof ApiError && [0, 401].includes(e.status)

/** Validate several entries as they were requested, or reject them. Everything that is decided is on screen. */
export function BulkDecision({ entries, action, close }: { entries: S['RiskEntry'][]; action: 'validate' | 'reject'; close: (done: boolean) => void }) {
  const [list] = useState(entries) // what was selected when it opened
  const [comment, set] = useState('')
  const [n, setN] = useState<number | null>(null)
  const [error, setError] = useState<unknown>()
  const [out, setOut] = useState<Outcome<S['RiskEntry']> | null>(null)
  const stop = useRef(false)
  const qc = useQueryClient()
  const toast = useToast()
  const busy = n !== null, reject = action === 'reject', done = reject ? 'rejected' : 'validated'
  const kev = list.filter((e) => e.kev && !e.validators.length).length
  const valid = list.filter((e) => e.status === 'validated').length
  const were = (k: number) => plural(k, 'entry was', 'entries were')
  // The server validates several at once. It rejects one at a time, so that can be stopped.
  const leave = () => { if (!busy) close(!!out); else if (reject) stop.current = true }
  const validateAll = async (): Promise<Outcome<S['RiskEntry']>> => {
    const r = await call(api.POST('/risks/decisions', { body: { entries: list.map((x) => x.id), comment } }))
    const bad = new Map(r.filter((x) => !x.ok).map((x) => [x.riskId, new Error(x.message ?? 'It was refused.')]))
    return { done: list.filter((e) => !bad.has(e.id)), failed: list.flatMap((item) => bad.has(item.id) ? [{ item, error: bad.get(item.id) }] : []), left: [] }
  }
  const rejectAll = () => each(list, (e) => call(api.POST('/projects/{projectId}/risks/{riskId}/decision', { params: { path: { projectId: e.projectId, riskId: e.id } }, body: { action: 'reject', comment } })), { fatal, stopped: () => stop.current, progress: setN })
  const submit = async () => {
    if (!comment.trim()) { setError(new Error('A decision needs a comment.')); return }
    stop.current = false; setN(0); setError(undefined)
    try {
      const r = await (reject ? rejectAll() : validateAll())
      toast(`${were(r.done.length)} ${done}.`, !r.done.length)
      await qc.invalidateQueries()
      if (r.failed.length || r.left.length) setOut(r); else close(true)
    } catch (x) { setError(x) } finally { setN(null) }
  }
  return (
    <Dialog open onOpenChange={(o) => !o && leave()} wide title={`${reject ? 'Reject' : 'Validate'} ${plural(list.length, 'entry', 'entries')}`} description={reject ? 'Each is rejected on its own, and keeps its own record.' : 'Each is validated as it was requested, and keeps its own record.'}>
      {out ? <div className="space-y-4">
        {out.done.length > 0 && <Alert tone="good">{were(out.done.length)} {done}.</Alert>}
        {out.failed.length > 0 && <Alert tone="warn" title={`${were(out.failed.length)} not ${done}`}><ul className="max-h-60 list-disc space-y-1 overflow-y-auto pl-5">{out.failed.map(({ item: e, error: x }) => <li key={e.id}>{e.vuln} in {e.package} ({e.projectSlug}, {e.registry}/{e.repository}): {message(x)}</li>)}</ul></Alert>}
        {out.left.length > 0 && <Alert tone="warn">{were(out.left.length)} not tried, and {out.left.length === 1 ? 'is' : 'are'} as before.</Alert>}
        <Actions><Button onClick={() => close(true)}>Close</Button></Actions></div> : (
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void submit() }}>
          <div role="region" aria-label="Selected entries" tabIndex={0} className="max-h-72 overflow-y-auto rounded-lg bg-subtle px-4 py-2 text-sm"><ul className="divide-y">{list.map((e) => <li key={e.id} className="space-y-1 py-2">
            <span className="flex flex-wrap items-center gap-1.5"><span className="font-medium">{e.vuln}</span><Severity s={e.severity} />{e.kev && <Kev />}<span className="text-muted">in {e.package} {e.version}, {e.projectSlug}, {e.registry}/{e.repository}</span></span>
            <span className="flex flex-wrap items-center gap-1.5 text-muted">Residual risk <Severity s={e.level} /> {e.assessment.likelihood} × {e.assessment.impact} = {e.score}, {word(e.assessment.exposure)}, {word(e.assessment.treatment)}, until {e.assessment.expiresOn}, requested by {e.requester}</span>
            <span className="block break-words">{e.assessment.justification}</span>{e.assessment.mitigations && <span className="block break-words text-muted">Mitigations: {e.assessment.mitigations}</span>}</li>)}</ul></div>
          {reject && valid > 0 && <Alert tone="warn">{plural(valid, 'entry is', 'entries are')} validated. Rejecting revokes {valid === 1 ? 'it' : 'them'}. Images that were already pushed stay where they are.</Alert>}
          {!reject && kev > 0 && <Alert tone="warn">{plural(kev, 'entry is', 'entries are')} known to be exploited. Another risk manager must validate {kev === 1 ? 'it' : 'them'} as well before {kev === 1 ? 'it counts' : 'they count'}.</Alert>}
          <Field label="Comment" required hint="Recorded on every entry">{(f) => <Textarea {...f} maxLength={4000} value={comment} onChange={(e) => set(e.target.value)} />}</Field>
          <FormError error={error} />
          <Actions><Button variant="outline" disabled={busy && !reject} onClick={leave}>Cancel</Button><Button type="submit" busy={busy} variant={reject ? 'danger' : 'primary'}>{reject ? 'Reject' : 'Validate'}</Button></Actions>
          {reject && <p className="text-right text-sm text-muted" role="status">{busy && `${n} of ${list.length} done. Cancel stops after the current one.`}</p>}
        </form>)}
    </Dialog>
  )
}
