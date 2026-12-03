// SPDX-License-Identifier: Apache-2.0

import { ArrowDownToLine, ChevronRight, Database, PenLine, ScanSearch, ShieldCheck } from 'lucide-react'
import { Fragment } from 'react'
import { Badge } from '@/components/ui/surface'
import type { S } from '@/lib/api'
import { plural } from '@/lib/format'

/** What every run does, in order. */
export function PipelineDiagram({ p }: { p: S['Pipeline'] }) {
  const steps = [
    [ArrowDownToLine, 'Pull', 'Layers in the cache first'],
    [ScanSearch, 'Scan', 'SBOM, then every database'],
    [ShieldCheck, 'Gate', 'Every Critical and High needs a validated risk'],
    [PenLine, p.signImages ? 'Sign + push' : 'Push', p.signing || !p.signImages ? 'Digest unchanged, tag last' : ''],
    [Database, 'Cache', `${p.cache.quotaGb} GB quota, kept for ${plural(p.cache.retentionDays, 'day')}`],
  ] as const
  return (
    <ol className="grid gap-2 md:grid-cols-[1fr_auto_1fr_auto_1fr_auto_1fr_auto_1fr]" aria-label="Pipeline">
      {steps.map(([Icon, title, text], i) => <Fragment key={title}>
        <li className="flex items-center gap-3 rounded-lg bg-subtle p-3 md:flex-col md:items-start md:gap-2"><Icon className="size-5 shrink-0 text-primary" aria-hidden /><div><p className="text-sm font-semibold">{title}</p><p className="text-xs text-muted">{text}</p>{title === 'Sign + push' && !p.signing && <Badge tone="critical">No signing key is active</Badge>}{title === 'Push' && <Badge tone="medium">Signing is off</Badge>}</div></li>
        {i < 4 && <li className="hidden items-center text-muted md:flex" aria-hidden><ChevronRight className="size-4" /></li>}
      </Fragment>)}
    </ol>
  )
}
