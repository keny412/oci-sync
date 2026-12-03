// SPDX-License-Identifier: Apache-2.0

import type { S } from './api'

type Image = S['Image']
type Finding = S['Finding']

/** One version of a tag, with the image of every platform. */
export type ImageGroup = { key: string; name: string; tagDigest: string; chart: boolean; platforms: Image[] }
/** A finding, with the platforms that have it. */
export type PlatformFinding = Finding & { platforms: string[] }

const first = (p: string) => ['linux/amd64', 'linux/arm64'].indexOf(p) + 1 || 3
const byPlatform = (a: Image, b: Image) => first(a.platform) - first(b.platform) || a.platform.localeCompare(b.platform) || a.digest.localeCompare(b.digest)

/** Groups platforms by tag and by what the tag pointed at: a tag that moved is two groups. */
export function groupImages(list: Image[]): ImageGroup[] {
  const groups = new Map<string, ImageGroup>()
  for (const i of list) {
    const key = [i.registry, i.repository, i.tag, i.tagDigest].join('|')
    const g = groups.get(key)
    if (g) g.platforms.push(i)
    else groups.set(key, { key, name: `${i.registry}/${i.repository}:${i.tag}`, tagDigest: i.tagDigest, chart: i.platform === 'chart', platforms: [i] })
  }
  for (const g of groups.values()) g.platforms.sort(byPlatform)
  return [...groups.values()]
}

/** The highest count of any platform. A sum would count a CVE once for each platform that has it. */
export function worstCounts(list: Image[]): S['Counts'] | undefined {
  const all = list.flatMap((i) => i.counts ?? [])
  if (!all.length) return undefined
  const most = (k: keyof S['Counts']) => Math.max(...all.map((c) => c[k]))
  return { critical: most('critical'), high: most('high'), medium: most('medium'), low: most('low'), kev: most('kev') }
}

// Unrated counts as High, as it does at the gate.
const rank: Record<Finding['severity'], number> = { critical: 4, high: 3, unknown: 3, medium: 2, low: 1 }
const union = (a?: string[], b?: string[]) => a || b ? [...new Set([...(a ?? []), ...(b ?? [])])] : undefined

/** One entry per vulnerability and package version. Where platforms differ, the worse one is shown. */
export function mergeFindings(list: { platform: string; findings: Finding[] }[]): PlatformFinding[] {
  const out = new Map<string, PlatformFinding>()
  for (const { platform, findings } of list) for (const f of findings) {
    const key = [f.id, f.family, f.package, f.version].join('|')
    const o = out.get(key)
    if (!o) { out.set(key, { ...f, platforms: [platform] }); continue }
    const worse = rank[f.severity] > rank[o.severity] ? f : o
    out.set(key, {
      ...o, severity: worse.severity, rated: worse.rated, kev: o.kev || f.kev, fixed: o.fixed ?? f.fixed, title: o.title ?? f.title,
      cvss: max(o.cvss, f.cvss), epss: max(o.epss, f.epss), sources: union(o.sources, f.sources)!, aliases: union(o.aliases, f.aliases), binaries: union(o.binaries, f.binaries), cwe: union(o.cwe, f.cwe),
      // A decision is shown as covering only if it covers the finding everywhere.
      decision: o.decision && f.decision ? (o.decision.covers ? f.decision : o.decision) : blocks(o) && !o.decision || blocks(f) && !f.decision ? undefined : o.decision ?? f.decision,
      platforms: o.platforms.includes(platform) ? o.platforms : [...o.platforms, platform],
    })
  }
  return [...out.values()].sort((a, b) => Number(b.kev) - Number(a.kev) || rank[b.severity] - rank[a.severity] || a.id.localeCompare(b.id) || a.package.localeCompare(b.package))
}

export const blocks = (f: Pick<Finding, 'severity'>) => rank[f.severity] >= 3
const max = (a?: number, b?: number) => a === undefined ? b : b === undefined ? a : Math.max(a, b)
