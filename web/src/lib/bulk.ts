// SPDX-License-Identifier: Apache-2.0

import type { S } from './api'

/** The server's limit for one bulk validation, and ours for one bulk assessment. */
export const maxBulk = 200

export const inboxKey = (x: Pick<S['InboxItem'], 'registryId' | 'repository' | 'vuln' | 'family' | 'package' | 'version'>) => [x.registryId, x.repository, x.vuln, x.family, x.package, x.version].join('|')

const same = <T>(l: T[]) => l.every((x) => x === l[0])
const exposures = ['isolated', 'internal', 'internet'] as const

/** Where one assessment for several findings starts: the most cautious of what each would start from. */
export function commonStart(items: S['InboxItem'][]): S['Assessment'] {
  const all = items.map((i) => i.suggested)
  const text = (l: (string | undefined)[]) => same(l) ? l[0] ?? '' : ''
  return {
    exposure: exposures[Math.max(...all.map((a) => exposures.indexOf(a.exposure)))],
    likelihood: Math.max(...all.map((a) => a.likelihood)), impact: Math.max(...all.map((a) => a.impact)),
    treatment: same(all.map((a) => a.treatment)) ? all[0].treatment : 'mitigate',
    mitigations: text(all.map((a) => a.mitigations)), justification: text(all.map((a) => a.justification)),
    expiresOn: all.map((a) => a.expiresOn).sort()[0],
  }
}

export type Outcome<T> = { done: T[]; failed: { item: T; error: unknown }[]; left: T[] }

/** Runs one after the other. A failure does not stop the others, unless it is fatal: then they would all fail. */
export async function each<T>(items: T[], run: (item: T) => Promise<unknown>, o: { fatal: (e: unknown) => boolean; stopped: () => boolean; progress: (n: number) => void }): Promise<Outcome<T>> {
  const out: Outcome<T> = { done: [], failed: [], left: [] }
  for (const [n, item] of items.entries()) {
    if (o.stopped()) { out.left = items.slice(n); break }
    try { await run(item); out.done.push(item) } catch (error) {
      out.failed.push({ item, error })
      if (o.fatal(error)) { out.left = items.slice(n + 1); break }
    }
    o.progress(n + 1)
  }
  return out
}

/** What of a selection can still be acted on. What a filter hides, or another person decided, is not part of it. */
export function chosen<T>(rows: T[], picked: ReadonlySet<string>, key: (x: T) => string, can: (x: T) => boolean): T[] {
  return rows.filter((x) => picked.has(key(x)) && can(x)).slice(0, maxBulk)
}
