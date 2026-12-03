// SPDX-License-Identifier: Apache-2.0

import { useState } from 'react'
import { chosen, maxBulk } from '@/lib/bulk'
import { plural } from '@/lib/format'

/** A selection over the rows that a filter leaves, on every page of the table. */
export function useSelection<T>(rows: T[], key: (x: T) => string, can: (x: T) => boolean = () => true) {
  const [picked, set] = useState<ReadonlySet<string>>(new Set())
  const able = rows.filter(can)
  const list = chosen(rows, picked, key, can)
  const held = new Set(list.map(key))
  // Starting from what is held forgets what is hidden or gone.
  const toggle = (x: T) => { const n = new Set(held); if (!n.delete(key(x)) && n.size < maxBulk) n.add(key(x)); set(n) }
  const full = able.length > 0 && list.length === Math.min(able.length, maxBulk)
  return { list, has: (x: T) => held.has(key(x)), can, toggle, able: able.length, full, all: () => set(full ? new Set() : new Set(able.slice(0, maxBulk).map(key))), clear: () => set(new Set()) }
}
type Selection<T> = ReturnType<typeof useSelection<T>>

const box = 'size-5 accent-primary'
export function PickAll<T>({ s, noun }: { s: Selection<T>; noun: string }) {
  const label = s.able > maxBulk ? `Select the first ${maxBulk} of ${plural(s.able, noun)}` : `Select all, ${plural(s.able, noun)}`
  return <input type="checkbox" className={box} aria-label={label} title={label} disabled={!s.able} checked={s.full} ref={(e) => { if (e) e.indeterminate = s.list.length > 0 && !s.full }} onChange={s.all} />
}
export function Pick<T>({ s, x, label }: { s: Selection<T>; x: T; label: string }) {
  return s.can(x) ? <input type="checkbox" className={box} aria-label={`Select ${label}`} checked={s.has(x)} onChange={() => s.toggle(x)} /> : null
}
