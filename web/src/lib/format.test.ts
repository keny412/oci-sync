// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict'
import test from 'node:test'
import { addMonths, ago, bytes, daysUntil, lines, shortDigest, utc } from './format'
import { level, maxMonths } from './risk'

const now = Date.parse('2026-11-30T12:00:00Z')
test('ago', () => {
  for (const [at, want] of [['2026-11-30T11:59:50Z', 'just now'], ['2026-11-30T12:00:10Z', 'in a moment'], ['2026-11-30T11:55:00Z', '5 minutes ago'], ['2026-11-30T11:59:00Z', '1 minute ago'],
    ['2026-11-30T15:00:00Z', 'in 3 hours'], ['2026-11-29T12:00:00Z', '1 day ago'], ['2026-09-30T12:00:00Z', '2 months ago'], ['2024-11-30T12:00:00Z', '2 years ago']] as const) assert.equal(ago(at, now), want)
  assert.equal(ago(undefined), 'never')
})
test('daysUntil counts UTC days', () => {
  assert.equal(daysUntil('2026-11-30', new Date('2026-11-30T23:59:00Z')), 0)
  assert.equal(daysUntil('2026-12-01', new Date('2026-11-30T00:01:00Z')), 1)
  assert.equal(daysUntil('2026-11-29', new Date('2026-11-30T12:00:00Z')), -1)
  assert.equal(daysUntil('2027-03-01', new Date('2027-02-28T12:00:00Z')), 1)
})
test('addMonths never skips a month', () => {
  assert.equal(addMonths(1, new Date('2027-01-31T10:00:00Z')), '2027-02-28')
  assert.equal(addMonths(8, new Date('2026-11-30T10:00:00Z')), '2027-07-30')
  assert.equal(addMonths(12, new Date('2028-02-29T10:00:00Z')), '2029-02-28')
  assert.equal(addMonths(1, new Date('2026-12-31T23:59:00Z')), '2027-01-31')
})
test('bytes, digests, lines, utc', () => {
  assert.equal(bytes(0), '0 B'); assert.equal(bytes(1536), '1.5 KB'); assert.equal(bytes(5 * 2 ** 30), '5.0 GB'); assert.equal(bytes(500 * 2 ** 30), '500 GB')
  assert.equal(shortDigest('sha256:' + 'a'.repeat(64)), 'aaaaaaaaaaaa')
  assert.deepEqual(lines(' a \n\n b'), ['a', 'b'])
  assert.equal(utc('2026-11-30T05:07:09+01:00'), '2026-11-30 04:07 UTC')
})
const p = { mediumFrom: 5, highFrom: 10, criticalFrom: 20, maxMonthsLow: 12, maxMonthsMedium: 12, maxMonthsHigh: 8, secondForKev: true, secondForCritical: false, blockUnscannable: false }
test('levels', () => {
  for (const [score, want] of [[1, 'low'], [4, 'low'], [5, 'medium'], [9, 'medium'], [10, 'high'], [16, 'high'], [20, 'critical'], [25, 'critical']] as const) assert.equal(level(score, p), want)
  assert.equal(maxMonths('high', p), 8); assert.equal(maxMonths('critical', p), 0)
})
