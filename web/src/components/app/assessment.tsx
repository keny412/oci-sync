// SPDX-License-Identifier: Apache-2.0

import { useState } from 'react'
import { Actions } from '@/components/ui/overlay'
import { Button } from '@/components/ui/button'
import { Field, Input, Select, Textarea } from '@/components/ui/form'
import { Alert, Badge } from '@/components/ui/surface'
import type { S } from '@/lib/api'
import { cn } from '@/lib/cn'
import { addMonths, plural } from '@/lib/format'
import { level, maxMonths, word } from '@/lib/risk'
import { FormError, Severity } from './common'

const scaleL = ['', 'Rare', 'Unlikely', 'Possible', 'Likely', 'Almost certain']
const scaleI = ['', 'Negligible', 'Minor', 'Moderate', 'Major', 'Severe']
const fill = { low: 'bg-low-bg text-low', medium: 'bg-medium-bg text-medium', high: 'bg-high-bg text-high', critical: 'bg-critical-bg text-critical' }

/** The 5×5 matrix. Picking a cell sets both values. */
export function Matrix({ l, i, policy, pick }: { l: number; i: number; policy: S['Policy']; pick?: (l: number, i: number) => void }) {
  const lv = level(l * i, policy)
  return (
    <div className="space-y-2">
      <table className="w-full max-w-sm table-fixed border-separate border-spacing-1 text-center text-sm">
        <caption className="mb-1 text-left text-sm font-medium">Residual risk: likelihood × impact</caption>
        <thead><tr><td className="w-8" />{[1, 2, 3, 4, 5].map((x) => <th key={x} scope="col" className="text-xs font-medium text-muted"><span className="sr-only">Impact </span>{x}</th>)}</tr></thead>
        <tbody>{[5, 4, 3, 2, 1].map((y) => <tr key={y}><th scope="row" className="text-xs font-medium text-muted"><span className="sr-only">Likelihood </span>{y}</th>
          {[1, 2, 3, 4, 5].map((x) => {
            const here = y === l && x === i, c = level(x * y, policy)
            const cls = cn('block h-9 w-full rounded-md leading-9 tabular-nums', fill[c], here && 'font-bold outline-2 outline-offset-1 outline-foreground')
            return <td key={x}>{pick ? <button type="button" className={cls} aria-pressed={here} aria-label={`Likelihood ${y}, impact ${x}: ${x * y}, ${c}`} onClick={() => pick(y, x)}>{x * y}</button> : <span className={cls}>{x * y}</span>}</td>
          })}</tr>)}</tbody>
      </table>
      <p className="text-sm" aria-live="polite">Score {l * i}: <Severity s={lv} /> <span className="text-muted">{maxMonths(lv, policy) ? `may be accepted for at most ${plural(maxMonths(lv, policy), 'month')}` : 'cannot be accepted'}</span></p>
    </div>
  )
}

type Subject = { vuln: string; where: string; severity: string; package: string; version: string; fixed?: string; kev: boolean }
type Props = { start: S['Assessment']; policy: S['Policy']; subject: Subject | Subject[]; submit: (a: S['Assessment']) => Promise<unknown>; cancel: () => void; action: string }

/** Everything that one assessment is for. Nobody should have to remember what they selected. */
function Subjects({ list }: { list: Subject[] }) {
  return <div role="region" aria-label="Selected findings" tabIndex={0} className="max-h-52 overflow-y-auto rounded-lg bg-subtle px-4 py-2 text-sm"><ul className="divide-y">{list.map((x) => <li key={[x.where, x.vuln, x.package, x.version].join('|')} className="py-2">
    <span className="flex flex-wrap items-center gap-1.5"><span className="font-medium">{x.vuln}</span><Severity s={x.severity} />{x.kev && <Badge tone="critical">Known exploited</Badge>}</span>
    <span className="block break-words text-muted">{x.where}, {x.package} {x.version}, {x.fixed ? `fixed in ${x.fixed}` : 'no fix available'}</span></li>)}</ul></div>
}

export function AssessmentForm({ start, policy, subject, submit, cancel, action }: Props) {
  const [a, set] = useState(start)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>()
  const put = (p: Partial<S['Assessment']>) => set((x) => ({ ...x, ...p }))
  const lv = level(a.likelihood * a.impact, policy)
  const months = maxMonths(lv, policy)
  const latest = months ? addMonths(months) : ''
  const kev = [subject].flat().filter((x) => x.kev).length
  const late = months > 0 && a.expiresOn > latest
  return (
    <form className="space-y-5" onSubmit={async (e) => { e.preventDefault(); setBusy(true); setError(undefined); try { await submit(a) } catch (x) { setError(x) } finally { setBusy(false) } }}>
      {Array.isArray(subject) ? <Subjects list={subject} /> : <dl className="grid gap-x-6 gap-y-2 rounded-lg bg-subtle p-4 text-sm sm:grid-cols-2">
        {([['Vulnerability', subject.vuln], ['Image', subject.where], ['Package', `${subject.package} ${subject.version}`], ['Fixed in', subject.fixed || 'No fix available']] as const).map(([k, v]) => <div key={k} className="min-w-0"><dt className="text-xs font-semibold text-muted">{k}</dt><dd className="break-words">{v}</dd></div>)}
        <div><dt className="text-xs font-semibold text-muted">Scanner severity</dt><dd className="mt-0.5 flex gap-1"><Severity s={subject.severity} />{subject.kev && <Badge tone="critical">Known exploited</Badge>}</dd></div>
      </dl>}
      {kev > 0 && policy.secondForKev && <Alert tone="warn">{Array.isArray(subject) ? `${plural(kev, 'finding is', 'findings are')} known to be exploited, so two risk managers must validate ${kev === 1 ? 'it' : 'each of them'}.` : 'It is known to be exploited, so two risk managers must validate this entry.'}</Alert>}
      <div className="grid gap-5 md:grid-cols-2">
        <div className="space-y-4">
          <Field label="Exposure">{(p) => <Select {...p} value={a.exposure} onChange={(e) => put({ exposure: e.target.value as S['Assessment']['exposure'] })}>{['internet', 'internal', 'isolated'].map((x) => <option key={x} value={x}>{word(x)}</option>)}</Select>}</Field>
          <Field label="Likelihood" hint="After mitigations">{(p) => <Select {...p} value={a.likelihood} onChange={(e) => put({ likelihood: +e.target.value })}>{[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}, {scaleL[n]}</option>)}</Select>}</Field>
          <Field label="Business impact">{(p) => <Select {...p} value={a.impact} onChange={(e) => put({ impact: +e.target.value })}>{[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}, {scaleI[n]}</option>)}</Select>}</Field>
        </div>
        <Matrix l={a.likelihood} i={a.impact} policy={policy} pick={(likelihood, impact) => put({ likelihood, impact })} />
      </div>
      {!months && <Alert tone="error" title="This risk is too high to accept">Reduce the likelihood or the impact with mitigations, or move to a fixed version.</Alert>}
      <Field label="Mitigations and compensating controls" required={a.treatment === 'mitigate'}>{(p) => <Textarea {...p} minLength={a.treatment === 'mitigate' ? 10 : undefined} maxLength={4000} value={a.mitigations ?? ''} onChange={(e) => put({ mitigations: e.target.value })} />}</Field>
      <div className="grid gap-5 md:grid-cols-2">
        <Field label="Requested treatment">{(p) => <Select {...p} value={a.treatment} onChange={(e) => put({ treatment: e.target.value as S['Assessment']['treatment'] })}>{['accept', 'mitigate', 'until_fix'].map((x) => <option key={x} value={x}>{word(x)}</option>)}</Select>}</Field>
        <Field label="Expires on" required hint={months ? `At the latest ${latest}` : undefined} error={late ? `A ${lv} risk may be accepted until ${latest} at the latest.` : undefined}>{(p) => <Input {...p} type="date" min={addMonths(0)} max={latest || undefined} value={a.expiresOn} onChange={(e) => put({ expiresOn: e.target.value })} />}</Field>
      </div>
      <Field label="Justification" required hint="Why the risk is acceptable, for the risk manager and the audit trail. At least 10 characters.">{(p) => <Textarea {...p} minLength={10} maxLength={4000} value={a.justification} onChange={(e) => put({ justification: e.target.value })} />}</Field>
      <FormError error={error} />
      <Actions><Button variant="outline" onClick={cancel}>Cancel</Button><Button type="submit" busy={busy} disabled={!months || late}>{action}</Button></Actions>
    </form>
  )
}
