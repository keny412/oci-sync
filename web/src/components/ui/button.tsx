// SPDX-License-Identifier: Apache-2.0

import { cva, type VariantProps } from 'class-variance-authority'
import { Loader2 } from 'lucide-react'
import { Slot } from 'radix-ui'
import type { ComponentProps } from 'react'
import { cn } from '@/lib/cn'

const variants = cva(
  'inline-flex items-center justify-center gap-2 rounded-lg text-sm font-medium whitespace-nowrap transition-colors select-none disabled:opacity-60 disabled:cursor-not-allowed [&_svg]:size-4 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        primary: 'bg-primary text-on-primary hover:bg-primary-hover',
        outline: 'border border-input bg-card text-foreground hover:bg-subtle',
        ghost: 'text-foreground hover:bg-subtle',
        danger: 'bg-danger text-on-danger hover:bg-danger-hover',
        link: 'text-primary underline underline-offset-4 hover:text-primary-hover !h-auto !px-0',
      },
      size: { md: 'h-10 px-4', sm: 'h-9 px-3', icon: 'size-10' },
    },
    defaultVariants: { variant: 'primary', size: 'md' },
  },
)

export function Button({ className, variant, size, asChild, busy, disabled, children, ...p }: ComponentProps<'button'> & VariantProps<typeof variants> & { asChild?: boolean; busy?: boolean }) {
  if (asChild) return <Slot.Root className={cn(variants({ variant, size }), className)} {...p}>{children}</Slot.Root>
  return (
    <button type="button" className={cn(variants({ variant, size }), className)} disabled={disabled || busy} aria-busy={busy || undefined} {...p}>
      {busy && <Loader2 className="animate-spin" aria-hidden />}
      {children}
    </button>
  )
}
