// SPDX-License-Identifier: Apache-2.0

export function bytes(n: number): string {
  const u = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++ }
  return `${i === 0 || n >= 100 ? Math.round(n) : n.toFixed(1)} ${u[i]}`
}

export function count(n: number): string { return n.toLocaleString('en-US') }

export function plural(n: number, one: string, many = one + 's'): string { return `${count(n)} ${n === 1 ? one : many}` }

const units: [number, string][] = [[60, 'second'], [60, 'minute'], [24, 'hour'], [30, 'day'], [12, 'month'], [Infinity, 'year']]

/** "5 minutes ago", "in 3 hours". */
export function ago(at: string | undefined, now = Date.now()): string {
  if (!at) return 'never'
  let v = (new Date(at).getTime() - now) / 1000
  const past = v < 0
  v = Math.abs(v)
  if (v < 45) return past ? 'just now' : 'in a moment'
  for (const [size, name] of units) {
    if (Math.round(v) < size) { const n = Math.round(v); return past ? `${plural(n, name)} ago` : `in ${plural(n, name)}` }
    v /= size
  }
  return ''
}

/** Days from today (UTC) until a date such as 2027-01-31. Negative in the past. */
export function daysUntil(date: string, now = new Date()): number {
  return Math.round((Date.parse(date + 'T00:00:00Z') - Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate())) / 86400000)
}

/** Schedules are in UTC, so times are shown in UTC and say so. */
export function utc(at: string | undefined): string {
  if (!at) return ''
  const d = new Date(at).toISOString()
  return `${d.slice(0, 10)} ${d.slice(11, 16)} UTC`
}

export function shortDigest(d: string): string { return d.startsWith('sha256:') ? d.slice(7, 19) : d }

export function addMonths(n: number, now = new Date()): string {
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + n, 1))
  const last = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate()
  d.setUTCDate(Math.min(now.getUTCDate(), last))
  return d.toISOString().slice(0, 10)
}

/** One entry per non-empty line. */
export function lines(s: string): string[] { return s.split('\n').map((x) => x.trim()).filter(Boolean) }
