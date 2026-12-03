// SPDX-License-Identifier: Apache-2.0

import { useQuery } from '@tanstack/react-query'
import { ClipboardCheck } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { Kev, Load, Page, Severity, When } from '@/components/app/common'
import { BulkDecision, DecisionDialog } from '@/components/app/decision'
import { Pick, PickAll, useSelection } from '@/components/app/select'
import { Button } from '@/components/ui/button'
import { Card, Empty, Table, Td, Th } from '@/components/ui/surface'
import { api, call, type S } from '@/lib/api'
import { word } from '@/lib/risk'

/** Everything that waits for this risk manager, over all their projects. */
export function Decisions() {
  const q = useQuery({ queryKey: ['decisions'], queryFn: () => call(api.GET('/risks/decisions')) })
  const sel = useSelection(q.data ?? [], (e) => e.id)
  const [act, setAct] = useState<{ e: S['RiskEntry']; a: 'validate' | 'reject' } | null>(null)
  const [bulk, setBulk] = useState<'validate' | 'reject' | null>(null)
  return (
    <Page title="My decisions" hint="Requests that wait for you, over every project whose risks you manage." action={sel.list.length > 0 && <><Button onClick={() => setBulk('validate')}>Validate {sel.list.length} selected</Button><Button variant="outline" onClick={() => setBulk('reject')}>Reject {sel.list.length} selected</Button></>}>
      <Card><Load q={q}>{(list) => !list.length ? <Empty icon={<ClipboardCheck />} title="Nothing waits for you" /> : (
        <Table label="Waiting for your decision"><thead><tr><Th><PickAll s={sel} noun="request" /></Th><Th>Vulnerability</Th><Th>Project and image</Th><Th>Assessment</Th><Th>Requested</Th><Th><span className="sr-only">Actions</span></Th></tr></thead>
          <tbody>{list.map((e) => <tr key={e.id}>
            <Td><Pick s={sel} x={e} label={`${e.vuln} in ${e.package}`} /></Td>
            <Td><span className="flex flex-wrap items-center gap-1.5"><Link className="font-medium text-primary underline" to={`/p/${e.projectId}/risks/${e.id}`}>{e.vuln}</Link><Severity s={e.severity} />{e.kev && <Kev />}</span><span className="mt-1 line-clamp-2 max-w-sm text-muted">{e.assessment.justification}</span></Td>
            <Td className="min-w-44 wrap-anywhere">{e.projectSlug}<span className="block text-xs text-muted">{e.registry}/{e.repository}, {e.package} {e.version}</span></Td>
            <Td><Severity s={e.level} /><span className="mt-1 block text-xs whitespace-nowrap text-muted">{e.assessment.likelihood} × {e.assessment.impact} = {e.score}, {word(e.assessment.exposure)}</span>{e.status === 'pending_second' && <span className="text-xs">Second validation</span>}</Td>
            <Td>{e.requester}<span className="block text-xs text-muted"><When at={e.createdAt} /></span></Td>
            <Td className="text-right"><span className="inline-flex gap-2"><Button size="sm" aria-label={`Validate ${e.vuln} in ${e.package}`} onClick={() => setAct({ e, a: 'validate' })}>Validate</Button><Button size="sm" variant="outline" aria-label={`Reject ${e.vuln} in ${e.package}`} onClick={() => setAct({ e, a: 'reject' })}>Reject</Button></span></Td></tr>)}</tbody></Table>)}</Load></Card>
      {act && <DecisionDialog entry={act.e} action={act.a} close={() => setAct(null)} />}
      {bulk && <BulkDecision entries={sel.list} action={bulk} close={(done) => { setBulk(null); if (done) sel.clear() }} />}
    </Page>
  )
}
