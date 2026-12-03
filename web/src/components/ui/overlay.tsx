// SPDX-License-Identifier: Apache-2.0

import { X } from 'lucide-react'
import { Dialog as D, DropdownMenu as M, Tabs as T, Toast as To, VisuallyHidden } from 'radix-ui'
import { createContext, type ReactNode, useCallback, useContext, useRef, useState } from 'react'
import { cn } from '@/lib/cn'
import { Button } from './button'

export function Dialog({ open, onOpenChange, title, description, children, wide, side }: { open: boolean; onOpenChange: (o: boolean) => void; title: string; description?: ReactNode; children: ReactNode; wide?: boolean; side?: boolean }) {
  // These dialogs have no trigger of their own, so focus must be returned by hand.
  const from = useRef<HTMLElement | null>(null)
  return (
    <D.Root open={open} onOpenChange={onOpenChange}>
      <D.Portal>
        <D.Overlay className="fixed inset-0 z-40 bg-black/50" />
        <D.Content onOpenAutoFocus={() => { from.current = document.activeElement as HTMLElement | null }} onCloseAutoFocus={(e) => { e.preventDefault(); from.current?.focus() }} className={cn('fixed z-50 flex flex-col bg-card text-foreground shadow-xl',
          side ? 'inset-y-0 left-0 w-72 max-w-[85vw]' : cn('inset-x-0 bottom-0 max-h-[92dvh] rounded-t-2xl sm:inset-auto sm:top-1/2 sm:left-1/2 sm:w-[calc(100vw-2rem)] sm:-translate-x-1/2 sm:-translate-y-1/2 sm:rounded-2xl', wide ? 'sm:max-w-4xl' : 'sm:max-w-lg'))}>
          <div className="flex items-start justify-between gap-4 border-b px-5 py-4">
            <div className="min-w-0"><D.Title className="font-semibold break-words">{title}</D.Title>{description ? <D.Description className="mt-0.5 text-sm text-muted">{description}</D.Description> : <VisuallyHidden.Root><D.Description>{title}</D.Description></VisuallyHidden.Root>}</div>
            <D.Close asChild><Button variant="ghost" size="icon" aria-label="Close" className="-my-1.5 -mr-2 shrink-0"><X /></Button></D.Close>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto p-5" tabIndex={-1}>{children}</div>
        </D.Content>
      </D.Portal>
    </D.Root>
  )
}

export function Actions({ children }: { children: ReactNode }) { return <div className="mt-6 flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">{children}</div> }

/** Not modal: the page stays reachable, and nothing focusable is hidden from assistive technology. */
export function Menu(p: React.ComponentProps<typeof M.Root>) { return <M.Root modal={false} {...p} /> }
export const MenuTrigger = M.Trigger
export function MenuContent({ children, label, align = 'end' }: { children: ReactNode; label: string; align?: 'start' | 'end' }) {
  return <M.Portal><M.Content aria-label={label} align={align} sideOffset={6} className="z-50 max-h-[70dvh] min-w-52 overflow-y-auto rounded-xl border bg-card p-1 text-sm shadow-xl">{children}</M.Content></M.Portal>
}
export function MenuItem({ className, ...p }: React.ComponentProps<typeof M.Item>) { return <M.Item className={cn('flex cursor-pointer items-center gap-2 rounded-lg px-3 py-2 outline-none data-highlighted:bg-subtle [&_svg]:size-4', className)} {...p} /> }
export function MenuLabel({ children }: { children: ReactNode }) { return <M.Label className="px-3 py-2 text-xs font-semibold text-muted">{children}</M.Label> }

export const Tabs = T.Root
export function TabList({ label, children }: { label: string; children: ReactNode }) { return <T.List aria-label={label} className="mb-4 flex gap-1 overflow-x-auto border-b">{children}</T.List> }
export function Tab({ value, children }: { value: string; children: ReactNode }) {
  return <T.Trigger value={value} className="-mb-px border-b-2 border-transparent px-3 py-2.5 text-sm font-medium whitespace-nowrap text-muted hover:text-foreground data-[state=active]:border-primary data-[state=active]:text-foreground">{children}</T.Trigger>
}
export function TabPanel({ value, children }: { value: string; children: ReactNode }) { return <T.Content value={value} className="outline-none">{children}</T.Content> }

type Note = { id: number; text: string; error?: boolean }
const Notes = createContext<(text: string, error?: boolean) => void>(() => {})
export const useToast = () => useContext(Notes)

export function Toasts({ children }: { children: ReactNode }) {
  const [notes, set] = useState<Note[]>([])
  const add = useCallback((text: string, error?: boolean) => set((n) => [...n.slice(-2), { id: Date.now() + Math.random(), text, error }]), [])
  return (
    <Notes.Provider value={add}>
      <To.Provider swipeDirection="right" duration={6000} label="Notification">
        {children}
        {notes.map((n) => (
          <To.Root key={n.id} onOpenChange={(o) => !o && set((l) => l.filter((x) => x.id !== n.id))} type={n.error ? 'foreground' : 'background'}
            className={cn('flex items-center justify-between gap-3 rounded-xl border bg-card px-4 py-3 text-sm shadow-xl', n.error && 'border-danger')}>
            <To.Description className="min-w-0 break-words">{n.text}</To.Description>
            <To.Close asChild><Button variant="ghost" size="icon" aria-label="Dismiss" className="-mr-2 size-8"><X /></Button></To.Close>
          </To.Root>
        ))}
        <To.Viewport className="fixed right-4 bottom-4 z-[60] flex w-96 max-w-[calc(100vw-2rem)] flex-col gap-2 outline-none" />
      </To.Provider>
    </Notes.Provider>
  )
}
