// SPDX-License-Identifier: Apache-2.0

import { Check, Field, Input } from '@/components/ui/form'
import type { S } from '@/lib/api'
import { Matrix } from './assessment'

type P = S['Policy']
const numbers: [keyof P, string, string][] = [['mediumFrom', 'Medium from', 'score'], ['highFrom', 'High from', 'score'], ['criticalFrom', 'Critical from', 'score'], ['maxMonthsLow', 'Low: at most', 'months'], ['maxMonthsMedium', 'Medium: at most', 'months'], ['maxMonthsHigh', 'High: at most', 'months']]
const flags: [keyof P, string, string?][] = [['secondForKev', 'Known exploited vulnerabilities need a second risk manager'], ['secondForCritical', 'Critical findings need a second risk manager'], ['blockUnscannable', 'Block images with content that no source can judge', 'Such as binaries without any metadata']]

export function PolicyFields({ p, set, disabled, platform }: { p: P; set: (p: P) => void; disabled?: boolean; platform?: P }) {
  return (
    <fieldset disabled={disabled} className="grid gap-6 lg:grid-cols-2">
      <div className="space-y-5">
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-3">{numbers.map(([k, label, unit]) => <Field key={k} label={`${label} (${unit})`} hint={platform ? `Platform: ${platform[k]}` : undefined}>{(a) => <Input {...a} type="number" inputMode="numeric" min={0} max={120} required value={p[k] as number} onChange={(e) => set({ ...p, [k]: +e.target.value })} />}</Field>)}</div>
        {flags.map(([k, label, hint]) => <Check key={k} label={label} hint={platform?.[k] ? 'The platform requires it' : hint} checked={p[k] as boolean} disabled={disabled || !!platform?.[k]} onChange={(e) => set({ ...p, [k]: e.target.checked })} />)}
        <p className="text-sm text-muted">A Critical residual risk can never be accepted.</p>
      </div>
      <Matrix l={3} i={3} policy={p} />
    </fieldset>
  )
}
