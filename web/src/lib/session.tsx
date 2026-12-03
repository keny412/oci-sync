// SPDX-License-Identifier: Apache-2.0

import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createContext, type ReactNode, useContext, useEffect } from 'react'
import { useParams } from 'react-router'
import { api, ApiError, call, type S } from './api'

type Session = { me: S['Me']; projects: S['Project'][] }
const Ctx = createContext<Session | null>(null)

export function useMe() {
  const s = useContext(Ctx)
  if (!s) throw new Error('not signed in')
  return s.me
}
export function useProjects() { return useContext(Ctx)?.projects ?? [] }

export function useSessionQuery() {
  const qc = useQueryClient()
  const q = useQuery({
    queryKey: ['me'], retry: false, staleTime: 60_000,
    queryFn: async () => { try { return await call(api.GET('/me')) } catch (e) { if (e instanceof ApiError && e.status === 401) return null; throw e } },
  })
  useEffect(() => {
    // The session ended: forget everything that was loaded with it.
    const out = () => { qc.removeQueries({ predicate: (x) => x.queryKey[0] !== 'me' }); qc.setQueryData(['me'], null) }
    window.addEventListener('signed-out', out)
    return () => window.removeEventListener('signed-out', out)
  }, [qc])
  return q
}

export function SessionProvider({ me, projects, children }: Session & { children: ReactNode }) { return <Ctx.Provider value={{ me, projects }}>{children}</Ctx.Provider> }

/** What the caller may do in the project of the current page. The server decides; this only hides what it would refuse. */
export function useProject() {
  const { pid = '' } = useParams()
  const me = useMe()
  const project = useProjects().find((p) => p.id === pid)
  const a = me.projects.find((p) => p.projectId === pid)
  // A platform admin has an owner's rights in every project.
  const owner = useAdmin() || a?.role === 'owner'
  return { pid, project, owner, riskManager: !!a?.riskManager, contribute: owner || a?.role === 'developer', editRules: (owner || !!a?.canEditRules) && !project?.archived, settings: owner || !!a?.riskManager }
}

export function useAdmin() { return useMe().platformRoles.includes('platform_admin') }
