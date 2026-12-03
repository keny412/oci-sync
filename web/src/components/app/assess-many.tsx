// SPDX-License-Identifier: Apache-2.0

import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useRef, useState } from 'react'
import { useParams } from 'react-router'
import { Button } from '@/components/ui/button'
import { Actions, Dialog, useToast } from '@/components/ui/overlay'
import { Alert } from '@/components/ui/surface'
import { api, ApiError, call, message, type S } from '@/lib/api'
import { commonStart, each, inboxKey, type Outcome } from '@/lib/bulk'
import { plural } from '@/lib/format'
import { AssessmentForm } from './assessment'
import { Load } from './common'

/** The assessment is the same for all, so all would fail: not allowed, not valid, archived, or no server. */
const invalid = (e: unknown) => e instanceof ApiError && (e.code === 'invalid_risk' || e.status === 400)
const fatal = (e: unknown) => invalid(e) || e instanceof ApiError && ([0, 401, 403].includes(e.status) || e.code === 'archived')

/** One assessment for several findings. Each becomes a request of its own, decided on its own. */
export function AssessMany({ items, close }: { items: S['InboxItem'][]; close: (done: boolean) => void }) {
  const { pid = '' } = useParams()
  const [list] = useState(items) // what was selected when it opened
  const [start] = useState(() => commonStart(items))
  const [n, setN] = useState<number | null>(null)
  const [out, setOut] = useState<Outcome<S['InboxItem']> | null>(null)
  const stop = useRef(false)
  const qc = useQueryClient()
  const toast = useToast()
  const pipe = useQuery({ queryKey: ['p', pid, 'pipeline'], queryFn: () => call(api.GET('/projects/{projectId}/pipeline', { params: { path: { projectId: pid } } })) })
  const leave = () => { if (n !== null) stop.current = true; else close(!!out) }
  const submit = async (assessment: S['Assessment']) => {
    stop.current = false; setN(0)
    const r = await each(list, ({ registryId, repository, vuln, family, package: pkg, version }) => call(api.POST('/projects/{projectId}/risks', { params: { path: { projectId: pid } }, body: { registryId, repository, vuln, family, package: pkg, version, assessment } })), { fatal, stopped: () => stop.current, progress: setN })
    setN(null)
    // Nothing was submitted: back to the form, which shows why.
    if (!r.done.length && r.failed.length === 1 && invalid(r.failed[0].error)) throw r.failed[0].error
    if (r.done.length) { toast(`${plural(r.done.length, 'request now waits', 'requests now wait')} for validation.`); await qc.invalidateQueries({ queryKey: ['p', pid] }) }
    if (r.failed.length || r.left.length) setOut(r); else close(true)
  }
  return (
    <Dialog open onOpenChange={(o) => !o && leave()} wide title={`Assess ${plural(list.length, 'finding')}`} description="The same assessment is requested for each. A risk manager decides on every one of them.">
      {out ? <div className="space-y-4">
        {out.done.length > 0 && <Alert tone="good">{plural(out.done.length, 'request was', 'requests were')} submitted.</Alert>}
        {out.failed.length > 0 && <Alert tone="error" title={`${plural(out.failed.length, 'finding was', 'findings were')} not submitted`}><ul className="max-h-60 list-disc space-y-1 overflow-y-auto pl-5">{out.failed.map(({ item, error }) => <li key={inboxKey(item)}>{item.vuln} in {item.package} ({item.registry}/{item.repository}): {message(error)}</li>)}</ul></Alert>}
        {out.left.length > 0 && <Alert tone="warn">{plural(out.left.length, 'finding was', 'findings were')} not tried, and still {out.left.length === 1 ? 'waits' : 'wait'} for an assessment.</Alert>}
        <Actions><Button onClick={() => close(true)}>Close</Button></Actions>
      </div> : <Load q={pipe} rows={4}>{({ policy }) => <>
        <AssessmentForm policy={policy} start={start} action={`Submit ${list.length} for validation`} cancel={leave} submit={submit} subject={list.map((i) => ({ ...i, where: `${i.registry}/${i.repository}` }))} />
        <p className="mt-2 text-right text-sm text-muted" role="status">{n !== null && `${n} of ${list.length} submitted. Cancel stops after the current one.`}</p>
      </>}</Load>}
    </Dialog>
  )
}
