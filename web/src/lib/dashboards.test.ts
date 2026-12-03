// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict'
import test from 'node:test'
import type { S } from './api'
import { total, trend } from './dashboards'

const d = (n: number, days: [string, number, number, number][]): S['Dashboard'] => ({
  inRegistry: n, blocked: n, incomplete: 0, untrusted: n, failed: 0, pendingValidations: n, critical: n, high: 2 * n, kev: 1,
  recent: [], upcoming: [], feeds: [], expiring: [], trend: days.map(([day, images, critical, high]) => ({ day, images, critical, high })),
})

test('total adds up every count', () => {
  const t = total([d(1, []), d(4, [])])
  assert.deepEqual(t, { inRegistry: 5, blocked: 5, incomplete: 0, untrusted: 5, failed: 0, pendingValidations: 5, kev: 2, critical: 5, high: 10 })
  assert.equal(total([]).critical, 0)
})

test('trend adds up each day, in order, also days only one project has', () => {
  const t = trend([d(0, [['2026-11-02', 1, 2, 3], ['2026-11-01', 1, 0, 1]]), d(0, [['2026-11-02', 2, 5, 0], ['2026-11-03', 1, 1, 1]])])
  assert.deepEqual(t, [{ day: '2026-11-01', images: 1, critical: 0, high: 1 }, { day: '2026-11-02', images: 3, critical: 7, high: 3 }, { day: '2026-11-03', images: 1, critical: 1, high: 1 }])
})
