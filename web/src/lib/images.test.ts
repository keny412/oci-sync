// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict'
import test from 'node:test'
import type { S } from './api'
import { groupImages, mergeFindings, worstCounts } from './images'

const image = (o: Partial<S['Image']>): S['Image'] => ({ id: 'i', registry: 'hub', repository: 'a/b', tag: '1', tagDigest: 'sha256:t', digest: 'sha256:d', platform: 'linux/amd64', size: 1, status: 'blocked', message: '', cached: false, updatedAt: '', ...o })
const counts = (critical: number, high: number) => ({ critical, high, medium: 0, low: 0, kev: 0 })
const finding = (o: Partial<S['Finding']>): S['Finding'] => ({ id: 'CVE-1', family: 'os', package: 'p', version: '1', severity: 'high', rated: true, sources: ['trivy'], kev: false, ...o })
const decision = (covers: boolean): S['FindingDecision'] => ({ entryId: 'e', status: 'validated', expiresOn: '2027-01-01', comment: '', covers })

test('platforms of a tag are one group, amd64 first', () => {
  const g = groupImages([image({ id: '1', platform: 'linux/s390x' }), image({ id: '2', platform: 'linux/arm64' }), image({ id: '3', tag: '2' }), image({ id: '4' }), image({ id: '5', platform: 'linux/arm/v7' })])
  assert.deepEqual(g.map((x) => [x.name, x.platforms.map((p) => p.platform)]), [['hub/a/b:1', ['linux/amd64', 'linux/arm64', 'linux/arm/v7', 'linux/s390x']], ['hub/a/b:2', ['linux/amd64']]])
})
test('a moved tag, another registry and another repository are other groups', () => {
  assert.equal(groupImages([image({}), image({ tagDigest: 'sha256:old' }), image({ registry: 'quay' }), image({ repository: 'a/c' })]).length, 4)
  assert.ok(groupImages([image({ platform: 'chart' })])[0].chart)
})
test('counts are the highest of any platform, not a sum', () => {
  assert.deepEqual(worstCounts([image({ counts: counts(1, 5) }), image({ counts: counts(2, 3) }), image({})]), counts(2, 5))
  assert.equal(worstCounts([image({})]), undefined)
})
test('a finding is listed once, with its platforms', () => {
  const m = mergeFindings([{ platform: 'amd', findings: [finding({}), finding({ id: 'CVE-2', severity: 'low' })] }, { platform: 'arm', findings: [finding({ sources: ['osv'] }), finding({ version: '2' })] }])
  assert.deepEqual(m.map((f) => [f.id, f.version, f.platforms]), [['CVE-1', '1', ['amd', 'arm']], ['CVE-1', '2', ['arm']], ['CVE-2', '1', ['amd']]])
  assert.deepEqual(m[0].sources, ['trivy', 'osv'])
})
test('the worse platform wins, in either order', () => {
  const a = finding({ severity: 'medium', epss: 0.1 }), b = finding({ severity: 'critical', rated: false, kev: true, epss: 0.7, fixed: '9' })
  for (const l of [[a, b], [b, a]]) { const [f] = mergeFindings(l.map((x, i) => ({ platform: `${i}`, findings: [x] }))); assert.deepEqual([f.severity, f.rated, f.kev, f.epss, f.fixed], ['critical', false, true, 0.7, '9']) }
})
test('a decision that does not cover one platform is not shown as covering', () => {
  const merged = (...l: S['Finding'][]) => mergeFindings(l.map((x, i) => ({ platform: `${i}`, findings: [x] })))[0].decision?.covers
  const yes = finding({ decision: decision(true) }), no = finding({ decision: decision(false) }), none = finding({})
  assert.equal(merged(yes, yes), true); assert.equal(merged(yes, no), false); assert.equal(merged(no, yes), false)
  assert.equal(merged(yes, none), undefined); assert.equal(merged(none, yes), undefined); assert.equal(merged(yes, none, yes), undefined)
  assert.equal(merged(yes, finding({ severity: 'low' })), true) // only blocking findings carry decisions
})
test('known exploited first, and unrated ranks as high', () => {
  const m = mergeFindings([{ platform: 'x', findings: [finding({ id: 'm', severity: 'medium' }), finding({ id: 'u', severity: 'unknown' }), finding({ id: 'c', severity: 'critical' }), finding({ id: 'k', severity: 'low', kev: true })] }])
  assert.deepEqual(m.map((f) => f.id), ['k', 'c', 'u', 'm'])
})
