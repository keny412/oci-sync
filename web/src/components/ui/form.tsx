// SPDX-License-Identifier: Apache-2.0

import { type ComponentProps, type ReactNode, useId } from 'react'
import { cn } from '@/lib/cn'

const control = 'w-full rounded-lg border border-input bg-card px-3 text-foreground placeholder:text-muted disabled:opacity-60 aria-[invalid=true]:border-danger'

export function Input({ className, ...p }: ComponentProps<'input'>) { return <input className={cn(control, 'h-10', className)} {...p} /> }

export function Textarea({ className, ...p }: ComponentProps<'textarea'>) { return <textarea className={cn(control, 'min-h-24 py-2', className)} {...p} /> }

/** A native select: it works with every screen reader, and as a wheel on phones. */
export function Select({ className, ...p }: ComponentProps<'select'>) { return <select className={cn(control, 'h-10 pr-8', className)} {...p} /> }

type FieldProps = { label: string; hint?: ReactNode; error?: string; required?: boolean; className?: string; children: (a: { id: string; 'aria-describedby'?: string; 'aria-invalid'?: boolean; required?: boolean }) => ReactNode }

export function Field({ label, hint, error, required, className, children }: FieldProps) {
  const id = useId()
  const described = [hint && id + '-h', error && id + '-e'].filter(Boolean).join(' ') || undefined
  return (
    <div className={cn('space-y-1.5', className)}>
      <label htmlFor={id} className="block text-sm font-medium">{label}{required && <span className="text-danger" aria-hidden> *</span>}</label>
      {children({ id, 'aria-describedby': described, 'aria-invalid': error ? true : undefined, required })}
      {hint && <p id={id + '-h'} className="text-sm text-muted">{hint}</p>}
      {error && <p id={id + '-e'} className="text-sm text-danger">{error}</p>}
    </div>
  )
}

export function Check({ label, hint, className, ...p }: Omit<ComponentProps<'input'>, 'type'> & { label: ReactNode; hint?: ReactNode }) {
  const id = useId()
  return (
    <div className={cn('flex items-start gap-3', className)}>
      <input id={id} type="checkbox" className="mt-0.5 size-5 shrink-0 accent-primary" aria-describedby={hint ? id + '-h' : undefined} {...p} />
      <div><label htmlFor={id} className="text-sm font-medium">{label}</label>{hint && <p id={id + '-h'} className="text-sm text-muted">{hint}</p>}</div>
    </div>
  )
}

/** Radio buttons that look like one segmented control. */
export function Choice<T extends string>({ legend, value, onChange, options, hideLegend }: { legend: string; value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; hideLegend?: boolean }) {
  const name = useId()
  return (
    <fieldset>
      <legend className={cn('mb-1.5 block text-sm font-medium', hideLegend && 'sr-only')}>{legend}</legend>
      <div className="inline-flex flex-wrap gap-1 rounded-lg border bg-subtle p-1">
        {options.map((o) => (
          <label key={o.value} className={cn('cursor-pointer rounded-md px-3 py-1.5 text-sm font-medium has-focus-visible:outline-2 has-focus-visible:outline-ring', o.value === value ? 'bg-card text-foreground shadow-card' : 'text-muted hover:text-foreground')}>
            <input type="radio" name={name} className="sr-only" checked={o.value === value} onChange={() => onChange(o.value)} />{o.label}
          </label>
        ))}
      </div>
    </fieldset>
  )
}
