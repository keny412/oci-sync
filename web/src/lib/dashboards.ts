// SPDX-License-Identifier: Apache-2.0

import type { S } from './api'

type D = S['Dashboard']
const sums = ['inRegistry', 'blocked', 'incomplete', 'untrusted', 'failed', 'pendingValidations', 'kev', 'critical', 'high'] as const
export type Sum = (typeof sums)[number]

/** Counts added up over projects. A vulnerability found in two projects counts in both. */
export function total(ds: D[]): Record<Sum, number> {
  const t = Object.fromEntries(sums.map((k) => [k, 0])) as Record<Sum, number>
  for (const d of ds) for (const k of sums) t[k] += d[k]
  return t
}

/** The trends of several projects, day by day. */
export function trend(ds: D[]): S['TrendDay'][] {
  const days = new Map<string, S['TrendDay']>()
  for (const d of ds) for (const x of d.trend) {
    const y = days.get(x.day) ?? { day: x.day, images: 0, critical: 0, high: 0 }
    days.set(x.day, { day: x.day, images: y.images + x.images, critical: y.critical + x.critical, high: y.high + x.high })
  }
  return [...days.values()].sort((a, b) => a.day.localeCompare(b.day))
}
