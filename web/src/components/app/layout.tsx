// SPDX-License-Identifier: Apache-2.0

import { useQueryClient } from '@tanstack/react-query'
import { Boxes, Check, ChevronsUpDown, ClipboardCheck, Cog, FileCode2, History, KeyRound, LayoutDashboard, LayoutGrid, LogOut, Menu as MenuIcon, Monitor, Moon, Search, Settings2, ShieldCheck, Sun, Workflow } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { NavLink, Outlet, useLocation, useMatch, useNavigate } from 'react-router'
import { Button } from '@/components/ui/button'
import { Dialog, Menu, MenuContent, MenuItem, MenuLabel, MenuTrigger, useToast } from '@/components/ui/overlay'
import { api, call, message } from '@/lib/api'
import { cn } from '@/lib/cn'
import { useAdmin, useMe, useProjects } from '@/lib/session'
import { type Theme, useTheme } from '@/lib/theme'
import { SearchDialog } from './search'

export function Logo({ className }: { className?: string }) {
  return <svg viewBox="0 0 32 32" className={className} aria-hidden><rect width="32" height="32" rx="8" className="fill-primary" /><path d="M16 6l8 4.5v5M16 6l-8 4.5v5m0 0L16 20l8-4.5m-16 0v5.5L16 26l8-5v-5.5" fill="none" className="stroke-on-primary" strokeWidth="2.2" strokeLinejoin="round" strokeLinecap="round" /></svg>
}

function Item({ to, icon, children, end, close }: { to: string; icon: ReactNode; children: ReactNode; end?: boolean; close?: () => void }) {
  return <li><NavLink to={to} end={end} onClick={close} className={({ isActive }) => cn('flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium [&_svg]:size-4.5 [&_svg]:shrink-0', isActive ? 'bg-accent text-on-accent' : 'text-foreground hover:bg-subtle')}>{icon}{children}</NavLink></li>
}

export const platformPages: [string, string][] = [['projects', 'Projects'], ['roles', 'Roles and identity'], ['registries', 'Source registries'], ['databases', 'Vulnerability databases'], ['signing', 'Signing and trust'],
  ['policies', 'Policies'], ['cache', 'Builder cache'], ['firewall', 'Firewall allowlist'], ['audit', 'Audit log']]

function Nav({ close }: { close?: () => void }) {
  const me = useMe()
  const admin = useAdmin()
  const pid = useCurrentProject()
  const a = me.projects.find((p) => p.projectId === pid)
  const platform = useLocation().pathname.startsWith('/platform')
  const head = 'px-3 pt-5 pb-1.5 text-xs font-semibold text-muted'
  const several = useProjects().length > 1
  return (
    <nav aria-label="Main" className="px-3 pb-6">
      {several && <ul className="pt-4"><Item to="/" end icon={<LayoutGrid />} close={close}>All projects</Item></ul>}
      {pid && <><h2 className={head}>Project</h2><ul className="space-y-0.5">
        <Item to={`/p/${pid}`} end icon={<LayoutDashboard />} close={close}>Dashboard</Item>
        <Item to={`/p/${pid}/risks`} icon={<ShieldCheck />} close={close}>Risk whitelist</Item>
        <Item to={`/p/${pid}/images`} icon={<Boxes />} close={close}>Images</Item>
        <Item to={`/p/${pid}/rules`} icon={<Workflow />} close={close}>Sync rules</Item>
        <Item to={`/p/${pid}/pushes`} icon={<History />} close={close}>Push history</Item>
        {(admin || a?.role === 'owner' || a?.riskManager) && <Item to={`/p/${pid}/settings`} icon={<Cog />} close={close}>Project settings</Item>}
      </ul></>}
      {me.projects.some((p) => p.riskManager) && <><h2 className={head}>Risk manager</h2><ul><Item to="/decisions" icon={<ClipboardCheck />} close={close}>My decisions</Item></ul></>}
      {admin && <><h2 className={head}>Platform</h2><ul className="space-y-0.5">
        <Item to="/platform" icon={<Settings2 />} close={close}>Platform settings</Item>
        {platform && <li><ul className="mt-0.5 ml-5 space-y-0.5 border-l pl-2">{platformPages.map(([k, t]) => <li key={k}><NavLink to={`/platform/${k}`} onClick={close} className={({ isActive }) => cn('block rounded-lg px-3 py-1.5 text-sm', isActive ? 'bg-accent font-medium text-on-accent' : 'text-muted hover:bg-subtle hover:text-foreground')}>{t}</NavLink></li>)}</ul></li>}
      </ul></>}
    </nav>
  )
}

/** The project of the page, or the last one that was open. */
function useCurrentProject(): string | undefined {
  const m = useMatch('/p/:pid/*')
  const projects = useProjects()
  let id = m?.params.pid
  try { if (id) sessionStorage.setItem('project', id); else id = sessionStorage.getItem('project') ?? undefined } catch { /* storage may be blocked */ }
  return projects.some((p) => p.id === id) ? id : projects[0]?.id
}

function Switcher() {
  const projects = useProjects()
  const go = useNavigate()
  const pid = useCurrentProject()
  const p = projects.find((x) => x.id === pid)
  const overview = useLocation().pathname === '/' && projects.length > 1
  if (!projects.length) return null
  return (
    <Menu>
      <MenuTrigger asChild><Button variant="outline" className="max-w-40 min-w-0 px-3 sm:max-w-64" aria-label={`Project: ${overview ? 'all' : p?.displayName ?? 'none'}. Switch project`}><span className="truncate">{overview ? 'All projects' : p?.displayName ?? 'Select a project'}</span><ChevronsUpDown aria-hidden /></Button></MenuTrigger>
      <MenuContent label="Projects" align="start"><MenuLabel>Projects</MenuLabel>
        {projects.length > 1 && <MenuItem onSelect={() => go('/')}><LayoutGrid aria-hidden /><span className="flex-1 font-medium">All projects</span>{overview && <Check aria-label="current" />}</MenuItem>}
        {projects.map((x) => <MenuItem key={x.id} onSelect={() => go(`/p/${x.id}`)}><span className="min-w-0 flex-1"><span className="block truncate font-medium">{x.displayName}</span><span className="block truncate text-xs text-muted">{x.slug}{x.archived && ', archived'}</span></span>{!overview && x.id === pid && <Check aria-label="current" />}</MenuItem>)}
      </MenuContent>
    </Menu>
  )
}

const themes: [Theme, string, ReactNode][] = [['light', 'Light', <Sun key="i" />], ['dark', 'Dark', <Moon key="i" />], ['system', 'Like the system', <Monitor key="i" />]]

function User() {
  const me = useMe()
  const go = useNavigate()
  const qc = useQueryClient()
  const toast = useToast()
  const [theme, setTheme] = useTheme()
  const initials = me.displayName.split(/\s+/).map((w) => w.match(/[\p{L}\p{N}]/u)?.[0] ?? '').filter(Boolean).slice(0, 2).join('').toUpperCase()
  const out = async () => {
    try { await call(api.POST('/auth/logout')) } catch (e) { toast(message(e), true); return }
    qc.removeQueries({ predicate: (x) => x.queryKey[0] !== 'me' })
    qc.setQueryData(['me'], null)
    go('/')
  }
  return (
    <Menu>
      <MenuTrigger asChild><button type="button" aria-label={`Account: ${me.displayName}`} className="grid size-10 shrink-0 place-items-center rounded-full bg-accent text-sm font-semibold text-on-accent">{initials}</button></MenuTrigger>
      <MenuContent label="Account">
        <div className="px-3 py-2"><p className="font-medium">{me.displayName}</p><p className="text-xs text-muted">{me.username}</p></div>
        <MenuItem onSelect={() => go('/account')}><KeyRound aria-hidden />API tokens</MenuItem>
        <MenuItem onSelect={() => go('/api-docs')}><FileCode2 aria-hidden />API documentation</MenuItem>
        <MenuLabel>Appearance</MenuLabel>
        {themes.map(([v, label, icon]) => <MenuItem key={v} onSelect={() => setTheme(v)}>{icon}<span className="flex-1">{label}</span>{theme === v && <Check aria-label="selected" />}</MenuItem>)}
        <div className="my-1 border-t" />
        <MenuItem onSelect={out}><LogOut aria-hidden />Sign out</MenuItem>
      </MenuContent>
    </Menu>
  )
}

export function Layout() {
  const [menu, setMenu] = useState(false)
  const [search, setSearch] = useState(false)
  return (
    <div className="min-h-dvh">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-lg focus:bg-card focus:px-4 focus:py-2">Skip to the content</a>
      <header className="sticky top-0 z-30 border-b bg-card pt-[env(safe-area-inset-top)]">
        <div className="flex h-16 items-center gap-2 px-4 sm:gap-3 lg:px-6">
          <Button variant="ghost" size="icon" className="-ml-2 lg:hidden" aria-label="Open the menu" onClick={() => setMenu(true)}><MenuIcon /></Button>
          <NavLink to="/" className="flex shrink-0 items-center gap-2.5 text-lg font-semibold tracking-tight" aria-label="OCI Sync, home"><Logo className="size-8" /><span className="hidden sm:inline" aria-hidden>OCI Sync</span></NavLink>
          <Switcher />
          <div className="flex-1" />
          <Button variant="outline" className="hidden w-64 justify-start font-normal text-muted md:inline-flex" onClick={() => setSearch(true)}><Search aria-hidden /><span className="flex-1 text-left">Search</span><kbd className="rounded border px-1.5 font-mono text-xs" aria-hidden>/</kbd></Button>
          <Button variant="ghost" size="icon" className="md:hidden" aria-label="Search" onClick={() => setSearch(true)}><Search /></Button>
          <User />
        </div>
      </header>
      <div className="mx-auto flex max-w-[100rem]">
        <aside className="sticky top-16 hidden h-[calc(100dvh-4rem)] w-64 shrink-0 overflow-y-auto lg:block"><Nav /></aside>
        <main id="main" tabIndex={-1} className="min-w-0 flex-1 px-4 py-6 outline-none lg:px-8"><Outlet /></main>
      </div>
      <Dialog open={menu} onOpenChange={setMenu} title="Menu" side><div className="-mx-5 -mt-5"><Nav close={() => setMenu(false)} /></div></Dialog>
      <SearchDialog open={search} set={setSearch} />
    </div>
  )
}
