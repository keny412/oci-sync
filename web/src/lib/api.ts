// SPDX-License-Identifier: Apache-2.0

import createClient from 'openapi-fetch'
import type { components, paths } from './schema'

export type S = components['schemas']

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public requestId?: string) { super(message) }
}

export const api = createClient<paths>({ baseUrl: '/api/v1', credentials: 'same-origin' })

/** Unwraps a response, or throws what the server said. */
export async function call<T>(p: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
  let r
  try { r = await p } catch { throw new ApiError(0, 'network', 'The server cannot be reached. Check your connection and try again.') }
  if (r.response.ok) return r.data as T
  const e = (r.error ?? {}) as Partial<S['Error']>
  if (r.response.status === 401) window.dispatchEvent(new Event('signed-out'))
  throw new ApiError(r.response.status, e.code ?? 'unknown', sentence(e.message ?? `The server answered ${r.response.status}.`), e.requestId)
}

export function sentence(s: string): string {
  const t = s.charAt(0).toUpperCase() + s.slice(1)
  return /[.!?]$/.test(t) ? t : t + '.'
}

export function message(e: unknown): string { return e instanceof Error ? e.message : 'Something went wrong.' }

/** Polls a test until it is no longer pending. */
export async function settle<T extends { status: string }>(get: () => Promise<T>, signal?: AbortSignal): Promise<T> {
  for (;;) {
    const t = await get()
    if (t.status !== 'pending') return t
    await new Promise((r) => setTimeout(r, 700))
    if (signal?.aborted) throw new ApiError(0, 'aborted', 'Cancelled.')
  }
}
