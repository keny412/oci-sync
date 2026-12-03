// SPDX-License-Identifier: Apache-2.0

import { useQuery } from '@tanstack/react-query'
import { TrendingUp } from 'lucide-react'
import { Load, Page } from '@/components/app/common'
import { Expiring, Feeds, LastPulls, NextPulls, Tile } from '@/components/app/dashboard'
import { Trend } from '@/components/app/trend'
import { Card, CardHead, Empty } from '@/components/ui/surface'
import { api, call } from '@/lib/api'
import { count } from '@/lib/format'
import { useProject } from '@/lib/session'

export function Dashboard() {
  const { pid, project } = useProject()
  const q = useQuery({ queryKey: ['p', pid, 'dashboard'], refetchInterval: 30_000, queryFn: () => call(api.GET('/projects/{projectId}/dashboard', { params: { path: { projectId: pid } } })) })
  const p = `/p/${pid}`
  const mine = <T,>(xs: T[]) => xs.map((x) => ({ ...x, pid }))
  return (
    <Page title="Dashboard" hint={project?.destination}>
      <Load q={q}>{(d) => {
        const unproven = d.incomplete + d.untrusted + d.failed
        return <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-6">
            <Tile to={`${p}/images`} label="In the internal registry" value={d.inRegistry} hint="tags" />
            <Tile to={`${p}/images?status=blocked`} label="Blocked" value={d.blocked} alarm hint={unproven ? `and ${count(unproven)} not proven safe` : 'tags'} />
            <Tile to={`${p}/risks?tab=whitelist&status=pending`} label="Pending validation" value={d.pendingValidations} hint="risk entries" />
            <Tile to={`${p}/risks`} label="Known exploited" value={d.kev} alarm hint="KEV vulnerabilities" />
            <Tile to={`${p}/risks`} label="Critical" value={d.critical} alarm hint="findings in current versions" />
            <Tile to={`${p}/risks`} label="High" value={d.high} hint="findings in current versions" />
          </div>
          <div className="grid gap-5 xl:grid-cols-3">
            <Card className="xl:col-span-2"><CardHead title="Critical and High findings" hint="Over all images of this project, as scanned each day" />
              {d.trend.some((x) => x.images) ? <Trend days={d.trend} /> : <Empty icon={<TrendingUp />} title="Nothing was scanned yet">The trend starts with the first image.</Empty>}</Card>
            <Feeds feeds={d.feeds} />
          </div>
          <div className="grid gap-5 xl:grid-cols-3">
            <LastPulls runs={mine(d.recent)} />
            <NextPulls runs={mine(d.upcoming)} />
            <Expiring entries={mine(d.expiring)} />
          </div>
        </>
      }}</Load>
    </Page>
  )
}
