// SPDX-License-Identifier: Apache-2.0

import { cva, type VariantProps } from 'class-variance-authority'
import { AlertTriangle, CheckCircle2, Info, XCircle } from 'lucide-react'
import type { ComponentProps, ReactNode } from 'react'
import { cn } from '@/lib/cn'

export function Card({ className, ...p }: ComponentProps<'section'>) { return <section className={cn('min-w-0 rounded-xl border bg-card shadow-card', className)} {...p} /> }

export function CardHead({ title, hint, action, as: H = 'h2' }: { title: ReactNode; hint?: ReactNode; action?: ReactNode; as?: 'h2' | 'h3' }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3 border-b px-5 py-4">
      <div className="min-w-0"><H className="font-semibold">{title}</H>{hint && <p className="mt-0.5 text-sm text-muted">{hint}</p>}</div>
      {action}
    </div>
  )
}

const badge = cva('inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-semibold whitespace-nowrap [&_svg]:size-3.5', {
  variants: {
    tone: {
      critical: 'bg-critical-bg text-critical', high: 'bg-high-bg text-high', medium: 'bg-medium-bg text-medium', low: 'bg-low-bg text-low',
      good: 'bg-good-bg text-good', info: 'bg-info-bg text-info', neutral: 'bg-subtle text-foreground',
    },
  },
  defaultVariants: { tone: 'neutral' },
})
export type Tone = NonNullable<VariantProps<typeof badge>['tone']>
export function Badge({ className, tone, ...p }: ComponentProps<'span'> & VariantProps<typeof badge>) { return <span className={cn(badge({ tone }), className)} {...p} /> }

const alerts = { info: ['bg-info-bg text-info', Info], good: ['bg-good-bg text-good', CheckCircle2], warn: ['bg-medium-bg text-medium', AlertTriangle], error: ['bg-critical-bg text-critical', XCircle] } as const
export function Alert({ tone = 'info', title, children, className }: { tone?: keyof typeof alerts; title?: string; children?: ReactNode; className?: string }) {
  const [cls, Icon] = alerts[tone]
  return (
    <div role={tone === 'error' ? 'alert' : 'status'} className={cn('flex gap-3 rounded-lg px-4 py-3 text-sm', cls, className)}>
      <Icon className="mt-0.5 size-4 shrink-0" aria-hidden />
      <div className="min-w-0 space-y-1 break-words">{title && <p className="font-semibold">{title}</p>}{children && <div>{children}</div>}</div>
    </div>
  )
}

export function Skeleton({ className }: { className?: string }) { return <div className={cn('animate-pulse rounded-md bg-subtle', className)} aria-hidden /> }

export function Loading({ rows = 5 }: { rows?: number }) {
  return <div role="status" className="space-y-3 p-5"><span className="sr-only">Loading…</span>{Array.from({ length: rows }, (_, i) => <Skeleton key={i} className="h-9 w-full" />)}</div>
}

export function Empty({ icon, title, children, action }: { icon?: ReactNode; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 px-6 py-12 text-center">
      {icon && <div className="mb-1 grid size-12 place-items-center rounded-full bg-subtle text-muted [&_svg]:size-6" aria-hidden>{icon}</div>}
      <p className="font-semibold">{title}</p>
      {children && <p className="max-w-prose text-sm text-muted">{children}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}

/** A table that scrolls on its own, so that the page never does sideways. */
export function Table({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return <div role="region" aria-label={label} tabIndex={0} className={cn('relative overflow-x-auto', className)}><table className="w-full min-w-[42rem] border-collapse text-sm">{children}</table></div>
}
export function Th({ className, ...p }: ComponentProps<'th'>) { return <th scope="col" className={cn('border-b bg-subtle px-4 py-2.5 text-left text-xs font-semibold text-muted whitespace-nowrap', className)} {...p} /> }
export function Td({ className, ...p }: ComponentProps<'td'>) { return <td className={cn('border-b px-4 py-3 align-top', className)} {...p} /> }

export function Mono({ className, ...p }: ComponentProps<'span'>) { return <span className={cn('font-mono text-[0.8125rem]', className)} {...p} /> }

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">{items.map(([k, v]) => <div key={k} className="min-w-0"><dt className="text-xs font-semibold text-muted">{k}</dt><dd className="mt-0.5 break-words">{v}</dd></div>)}</dl>
}
