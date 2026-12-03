// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict'
import test from 'node:test'
import type { S } from './api'
import { chosen, commonStart, each, inboxKey, maxBulk } from './bulk'

const item = (o: Partial<S['Assessment']>, vuln = 'CVE-1') => ({ registryId: 'r', repository: 'a', vuln, family: 'os', package: 'p', version: '1', suggested: { exposure: 'internal', likelihood: 3, impact: 3, treatment: 'until_fix', justification: '', expiresOn: '2027-03-01', ...o } }) as S['InboxItem']
const opts = { fatal: () => false, stopped: () => false, progress: () => {} }

test('one assessment starts from the most cautious of all', () => {
  const l = [item({ likelihood: 4, expiresOn: '2027-02-01' }), item({ impact: 4, exposure: 'internet' }), item({ exposure: 'isolated' })]
  for (const x of [l, [...l].reverse()]) { const a = commonStart(x); assert.deepEqual([a.exposure, a.likelihood, a.impact, a.expiresOn, a.treatment], ['internet', 4, 4, '2027-02-01', 'until_fix']) }
})
test('texts and treatment are kept only if they are the same for all', () => {
  assert.equal(commonStart([item({ justification: 'x' }), item({ justification: 'x' })]).justification, 'x')
  const a = commonStart([item({ justification: 'x', mitigations: 'm' }), item({ treatment: 'mitigate' })])
  assert.deepEqual([a.justification, a.mitigations, a.treatment], ['', '', 'mitigate'])
})
test('each goes on after a failure, and keeps the order', async () => {
  const seen: number[] = [], steps: number[] = []
  const r = await each([1, 2, 3], async (n) => { seen.push(n); if (n === 2) throw new Error('no') }, { ...opts, progress: (n) => steps.push(n) })
  assert.deepEqual([seen, steps, r.done, r.failed.map((f) => f.item), r.left], [[1, 2, 3], [1, 2, 3], [1, 3], [2], []])
})
test('each stops at a fatal failure, or when told to', async () => {
  const r = await each([1, 2, 3], async () => { throw new Error('signed out') }, { ...opts, fatal: () => true })
  assert.deepEqual([r.done, r.failed.length, r.left], [[], 1, [2, 3]])
  let n = 0
  const s = await each([1, 2, 3], async () => { n++ }, { ...opts, stopped: () => n >= 1 })
  assert.deepEqual([s.done, s.left], [[1], [2, 3]])
})
test('a selection holds only what is shown and can be acted on', () => {
  const rows = ['a', 'b', 'c'], key = (x: string) => x
  assert.deepEqual(chosen(rows, new Set(['a', 'c', 'hidden']), key, (x) => x !== 'c'), ['a'])
  const many = Array.from({ length: 300 }, (_, i) => `${i}`)
  assert.equal(chosen(many, new Set(many), key, () => true).length, maxBulk)
})
test('keys tell every part apart', () => {
  const a = item({})
  assert.notEqual(inboxKey(a), inboxKey({ ...a, version: '2' })); assert.notEqual(inboxKey(a), inboxKey({ ...a, repository: 'b' })); assert.notEqual(inboxKey(a), inboxKey({ ...a, family: 'npm' }))
})
