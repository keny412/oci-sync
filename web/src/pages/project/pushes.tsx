// SPDX-License-Identifier: Apache-2.0

import { useInfiniteQuery } from '@tanstack/react-query'
import { History } from 'lucide-react'
import { useState } from 'react'
import { Load, Page, Status, When } from '@/components/app/common'
import { useDebounced } from '@/components/app/search'
import { Button } from '@/components/ui/button'
import { Input, Select } from '@/components/ui/form'
import { Badge, Card, Empty, Mono, Table, Td, Th } from '@/components/ui/surface'
import { api, call, type S } from '@/lib/api'
import { shortDigest } from '@/lib/format'
import { useProject } from '@/lib/session'

export function Pushes() {
  const { pid } = useProject()
  const [text, setText] = useState('')
  const [result, setResult] = useState<'' | 'pushed' | 'not_pushed'>('')
  const search = useDebounced(text.trim(), 300)
  const q = useInfiniteQuery({
    queryKey: ['p', pid, 'pushes', search, result], initialPageParam: undefined as number | undefined, getNextPageParam: (p: S['PushPage']) => p.next,
    queryFn: ({ pageParam }) => call(api.GET('/projects/{projectId}/pushes', { params: { path: { projectId: pid }, query: { before: pageParam, search: search || undefined, result: result || undefined } } })),
  })
  return (
    <Page title="Push history" hint="What reached the internal registry, what did not, and why. A refusal is listed once until something changes.">
      <Card>
        <div className="flex flex-col gap-3 border-b p-4 sm:flex-row"><Input type="search" aria-label="Search by image, tag or digest" placeholder="Image, tag or digest" value={text} onChange={(e) => setText(e.target.value)} className="sm:max-w-sm" />
          <Select aria-label="Filter by result" value={result} onChange={(e) => setResult(e.target.value as typeof result)} className="sm:w-48"><option value="">All results</option><option value="pushed">Pushed</option><option value="not_pushed">Not pushed</option></Select></div>
        <Load q={{ ...q, data: q.data?.pages.flatMap((p) => p.items) }}>{(rows) => !rows.length ? <Empty icon={<History />} title={search || result ? 'Nothing matches' : 'Nothing was pushed yet'} /> : <>
          <Table label="Push history"><thead><tr><Th>When</Th><Th>Image</Th><Th>Result</Th><Th>Pushed as</Th><Th>Digest</Th><Th>Signature</Th></tr></thead>
            <tbody>{rows.map((h) => <tr key={h.id}><Td><When at={h.createdAt} /></Td><Td className="min-w-44 font-medium wrap-anywhere">{h.registry}/{h.repository}:{h.tag}{h.repackaged && <Badge className="ml-1" tone="info">Repackaged</Badge>}</Td>
              <Td><Status s={h.result} />{h.reason && <span className="mt-1 block max-w-xs text-xs break-words text-muted">{h.reason}</span>}{h.upstream && <span className="mt-1 block max-w-xs text-xs text-muted">Upstream signature: {h.upstream}</span>}</Td>
              <Td>{h.destination?.split(' ').map((d) => <span key={d} className="block break-all">{d}</span>) ?? <span className="text-muted">–</span>}</Td><Td>{(h.digest ?? h.source).split(' ').map((d) => <Mono key={d} className="block" title={d}>{shortDigest(d)}</Mono>)}</Td><Td>{h.key ? <>{h.key}{h.signature?.split(' ').map((d) => <Mono key={d} className="block text-muted" title={d}>{shortDigest(d)}</Mono>)}</> : h.result === 'pushed' ? <Badge tone="medium">Unsigned</Badge> : <span className="text-muted">–</span>}</Td></tr>)}</tbody></Table>
          {q.hasNextPage && <div className="p-4 text-center"><Button variant="outline" busy={q.isFetchingNextPage} onClick={() => q.fetchNextPage()}>Load older</Button></div>}</>}</Load>
      </Card>
    </Page>
  )
}
