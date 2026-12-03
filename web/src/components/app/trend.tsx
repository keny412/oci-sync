// SPDX-License-Identifier: Apache-2.0

import { useCallback, useId, useState } from 'react'
import { Table, Td, Th } from '@/components/ui/surface'
import { Button } from '@/components/ui/button'
import type { S } from '@/lib/api'
import { count } from '@/lib/format'

const H = 220, L = 44, T = 12, B = 28

function ticks(max: number): number[] {
  const raw = Math.max(max, 1) / 4
  const mag = 10 ** Math.floor(Math.log10(raw))
  const step = Math.max(1, [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw) ?? raw)
  const out = [0]
  while (out[out.length - 1] < max) out.push(out[out.length - 1] + step)
  return out.length > 1 ? out : [0, 1]
}

function label(day: string) { return new Date(day + 'T00:00:00Z').toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' }) }

/** Critical and High findings over 30 days: two lines, one axis. */
export function Trend({ days }: { days: S['TrendDay'][] }) {
  const [at, set] = useState<number | null>(null)
  const [table, setTable] = useState(false)
  const id = useId()
  // Drawn at the size it has on screen, so that its text is never scaled down.
  const [W, setW] = useState(640)
  const box = useCallback((el: HTMLDivElement | null) => {
    if (!el) return
    const o = new ResizeObserver(([e]) => setW(Math.max(260, Math.round(e.contentRect.width))))
    o.observe(el)
    return () => o.disconnect()
  }, [])
  const first = days.findIndex((d) => d.images > 0)
  const ys = ticks(Math.max(...days.map((d) => Math.max(d.critical, d.high))))
  const top = ys[ys.length - 1]
  // Room for the end labels, however large the numbers are.
  const end = days[days.length - 1]
  const R = 20 + 7 * Math.max(`${count(end.critical)} Crit.`.length, `${count(end.high)} High`.length)
  const x = (i: number) => L + (i * (W - L - R)) / Math.max(1, days.length - 1)
  const y = (v: number) => T + (H - T - B) * (1 - v / top)
  const path = (k: 'critical' | 'high') => days.slice(first).map((d, i) => `${i ? 'L' : 'M'}${x(i + first).toFixed(1)} ${y(d[k]).toFixed(1)}`).join('')
  const series = [['critical', 'Critical', 'var(--chart-critical)'], ['high', 'High', 'var(--chart-high)']] as const
  const last = days[days.length - 1]
  // Two end labels that would overlap are moved apart; the legend still names them.
  const gap = Math.abs(y(last.critical) - y(last.high))
  const shift = gap < 16 ? (16 - gap) / 2 : 0
  const move = (i: number) => set(Math.min(days.length - 1, Math.max(first, i)))
  return (
    <figure className="space-y-3 p-5">
      <figcaption className="flex flex-wrap items-center justify-between gap-2">
        <ul className="flex gap-4 text-sm" aria-label="Legend">{series.map(([k, n, c]) => <li key={k} className="flex items-center gap-2"><svg width="18" height="8" aria-hidden><line x1="1" x2="17" y1="4" y2="4" stroke={c} strokeWidth="2" strokeLinecap="round" /></svg>{n}</li>)}</ul>
        <Button variant="outline" size="sm" aria-pressed={table} onClick={() => setTable(!table)}>{table ? 'Show chart' : 'Show table'}</Button>
      </figcaption>
      {table ? (
        <Table label="Findings per day" className="max-h-72 overflow-y-auto"><thead><tr><Th>Day</Th><Th className="text-right">Critical</Th><Th className="text-right">High</Th><Th className="text-right">Images scanned</Th></tr></thead>
          <tbody>{days.map((d) => <tr key={d.day}><Td>{d.day}</Td>{[d.critical, d.high, d.images].map((v, i) => <Td key={i} className="text-right tabular-nums">{d.images ? count(v) : '–'}</Td>)}</tr>)}</tbody></Table>
      ) : (
        <div ref={box} className="relative">
          <svg viewBox={`0 0 ${W} ${H}`} className="block w-full touch-pan-y" role="slider" tabIndex={0} aria-label="Findings per day. Use the arrow keys to read each day." aria-valuemin={first + 1} aria-valuemax={days.length} aria-valuenow={(at ?? days.length - 1) + 1}
            aria-valuetext={`${label(days[at ?? days.length - 1].day)}: ${days[at ?? days.length - 1].critical} critical, ${days[at ?? days.length - 1].high} high`} aria-describedby={id}
            onPointerMove={(e) => { const b = e.currentTarget.getBoundingClientRect(); move(Math.round((((e.clientX - b.left) / b.width) * W - L) / ((W - L - R) / (days.length - 1)))) }} onPointerLeave={() => set(null)} onBlur={() => set(null)} onFocus={() => move(days.length - 1)}
            onKeyDown={(e) => { const n = at ?? days.length - 1; if (e.key === 'ArrowLeft') move(n - 1); else if (e.key === 'ArrowRight') move(n + 1); else if (e.key === 'Home') move(first); else if (e.key === 'End') move(days.length - 1); else return; e.preventDefault() }}>
            <desc id={id}>{`From ${days[first].critical} critical and ${days[first].high} high to ${last.critical} critical and ${last.high} high.`}</desc>
            {ys.map((v) => <g key={v}><line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke={v ? 'var(--chart-grid)' : 'var(--chart-axis)'} /><text x={L - 8} y={y(v) + 4} textAnchor="end" className="fill-muted text-[11px] tabular-nums">{count(v)}</text></g>)}
            {(W < 420 ? [0, 15, days.length - 1] : [0, 10, 20, days.length - 1]).map((i) => <text key={i} x={x(i)} y={H - 8} textAnchor={i === 0 ? 'start' : i === days.length - 1 ? 'end' : 'middle'} className="fill-muted text-[11px]">{label(days[i].day)}</text>)}
            {at !== null && <line x1={x(at)} x2={x(at)} y1={T} y2={H - B} stroke="var(--chart-axis)" />}
            {series.map(([k, , c]) => <path key={k} d={path(k)} fill="none" stroke={c} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />)}
            {series.map(([k, n, c]) => { const i = at ?? days.length - 1; const up = (k === 'critical') === (last.critical >= last.high); return <g key={k}>
              <circle cx={x(i)} cy={y(days[i][k])} r="4" fill={c} stroke="var(--card)" strokeWidth="2" />
              {at === null && <text x={x(i) + 8} y={y(last[k]) + 4 + (up ? -shift : shift)} className="fill-foreground text-[11px] font-semibold">{count(last[k])} {n === 'Critical' ? 'Crit.' : n}</text>}</g> })}
          </svg>
          {at !== null && <div className="pointer-events-none absolute top-0 rounded-lg border bg-card px-3 py-2 text-xs shadow-lg" style={{ left: `${(x(at) / W) * 100}%`, transform: `translateX(${at > days.length / 2 ? 'calc(-100% - 10px)' : '10px'})` }}>
            <p className="mb-1 text-muted">{label(days[at].day)}, {days[at].images} image{days[at].images === 1 ? '' : 's'}</p>
            {series.map(([k, n, c]) => <p key={k} className="flex items-center gap-2"><svg width="12" height="4" aria-hidden><line x1="1" x2="11" y1="2" y2="2" stroke={c} strokeWidth="2" /></svg><strong>{count(days[at][k])}</strong><span className="text-muted">{n}</span></p>)}
          </div>}
        </div>
      )}
    </figure>
  )
}
