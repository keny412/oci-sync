// SPDX-License-Identifier: Apache-2.0

import { useQuery } from '@tanstack/react-query'
import { FolderKanban } from 'lucide-react'
import { lazy, Suspense } from 'react'
import { createBrowserRouter, Navigate, Outlet, RouterProvider, useParams, useRouteError } from 'react-router'
import { Failure, Page } from '@/components/app/common'
import { Layout, Logo } from '@/components/app/layout'
import { Button } from '@/components/ui/button'
import { Alert, Card, Empty, Loading } from '@/components/ui/surface'
import { api, call } from '@/lib/api'
import { SessionProvider, useAdmin, useMe, useProjects, useSessionQuery } from '@/lib/session'
import { Account } from '@/pages/account'
import { Decisions } from '@/pages/decisions'
import { Login } from '@/pages/login'
import { Overview } from '@/pages/overview'
import { Audit, Cache, Databases, Firewall, Policies, Projects, Roles } from '@/pages/platform/general'
import { Registries } from '@/pages/platform/registries'
import { Signing } from '@/pages/platform/signing'
import { Dashboard } from '@/pages/project/dashboard'
import { ImagePage, Images } from '@/pages/project/images'
import { Pushes } from '@/pages/project/pushes'
import { RiskPage, Risks } from '@/pages/project/risks'
import { RuleEditor } from '@/pages/project/rule-editor'
import { RulePage, Rules } from '@/pages/project/rules'
import { ProjectSettings } from '@/pages/project/settings'

const ApiDocs = lazy(() => import('@/pages/api-docs'))

function Home() {
  const projects = useProjects()
  const me = useMe()
  const admin = useAdmin()
  // With several projects, the start is what they have in common. With one, it is that project.
  if (projects.length > 1) return <Overview />
  if (projects.length) return <Navigate to={`/p/${(projects.find((p) => !p.archived) ?? projects[0]).id}`} replace />
  if (admin) return <Navigate to="/platform/projects" replace />
  return <Page title="Welcome"><Card><Empty icon={<FolderKanban />} title="You are not a member of any project yet">Ask a project owner to add {me.username}.</Empty></Card></Page>
}

function Missing() { return <Page title="Not found"><Card><Empty title="This page does not exist" action={<Button asChild variant="outline"><a href="/">Go to the start</a></Button>} /></Card></Page> }

/** A page of a project remounts when the project changes, so nothing carries over. */
function ProjectGuard() {
  const { pid } = useParams()
  return useProjects().some((p) => p.id === pid) ? <Outlet key={pid} /> : <Missing />
}
function AdminGuard() { return useAdmin() ? <Outlet /> : <Missing /> }
function Crash() { const e = useRouteError(); return <main className="mx-auto max-w-xl p-6"><Alert tone="error" title="This page failed">{e instanceof Error ? e.message : 'Reload it to try again.'}</Alert></main> }

const router = createBrowserRouter([{
  element: <Layout />, errorElement: <Crash />,
  children: [
    { index: true, element: <Home /> }, { path: 'account', element: <Account /> }, { path: 'decisions', element: <Decisions /> },
    { path: 'api-docs', element: <Suspense fallback={<Loading />}><ApiDocs /></Suspense> },
    { path: 'p/:pid', element: <ProjectGuard />, children: [
      { index: true, element: <Dashboard /> }, { path: 'risks', element: <Risks /> }, { path: 'risks/:rid', element: <RiskPage /> }, { path: 'images', element: <Images /> }, { path: 'images/:iid', element: <ImagePage /> },
      { path: 'rules', element: <Rules /> }, { path: 'rules/new', element: <RuleEditor /> }, { path: 'rules/:id', element: <RulePage /> }, { path: 'rules/:id/edit', element: <RuleEditor /> }, { path: 'pushes', element: <Pushes /> }, { path: 'settings', element: <ProjectSettings /> }, { path: '*', element: <Missing /> }] },
    { path: 'platform', element: <AdminGuard />, children: [
      { index: true, element: <Navigate to="projects" replace /> }, { path: 'projects', element: <Projects /> }, { path: 'roles', element: <Roles /> }, { path: 'registries', element: <Registries /> }, { path: 'databases', element: <Databases /> }, { path: 'signing', element: <Signing /> },
      { path: 'policies', element: <Policies /> }, { path: 'cache', element: <Cache /> }, { path: 'firewall', element: <Firewall /> }, { path: 'audit', element: <Audit /> }, { path: '*', element: <Missing /> }] },
    { path: '*', element: <Missing /> },
  ],
}])

export function App() {
  const me = useSessionQuery()
  const projects = useQuery({ queryKey: ['projects', me.data?.id], enabled: !!me.data, queryFn: () => call(api.GET('/projects')) })
  const splash = <main className="grid min-h-dvh place-items-center" role="status"><Logo className="size-14 animate-pulse" /><span className="sr-only">Loading…</span></main>
  if (me.error && !me.data) return <main className="mx-auto max-w-xl p-6"><Failure error={me.error} retry={() => me.refetch()} /></main>
  if (me.data === undefined) return splash
  if (!me.data) return <Login />
  if (projects.error && !projects.data) return <main className="mx-auto max-w-xl p-6"><Failure error={projects.error} retry={() => projects.refetch()} /></main>
  if (!projects.data) return splash
  return <SessionProvider me={me.data} projects={projects.data}><RouterProvider router={router} /></SessionProvider>
}
