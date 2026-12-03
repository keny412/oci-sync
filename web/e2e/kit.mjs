// SPDX-License-Identifier: Apache-2.0

import AxeBuilder from '@axe-core/playwright'
import { AsyncLocalStorage } from 'node:async_hooks'
import fs from 'node:fs'
import test from 'node:test'
import { chromium } from 'playwright-core'

// The address file that `go test -run TestServeUI ./internal/httpapi` writes.
export const env = JSON.parse(fs.readFileSync(process.env.OCISYNC_UI_SERVE, 'utf8'))
export const P = `/p/${env.project}`
const args = ['--no-sandbox', '--disable-dev-shm-usage', '--headless=shell', ...(process.env.CHROMIUM_ARGS ?? '').split(' ').filter(Boolean)]
const states = {}
const scope = new AsyncLocalStorage()

/** A test that closes every browser it opened, also when it fails. */
export function scene(name, fn) {
  test(name, { timeout: 180000 }, async () => { const mine = []; try { await scope.run(mine, fn) } catch (e) {
    if (process.env.SHOTS) for (const [i, b] of mine.entries()) await b.page?.screenshot({ path: `${process.env.SHOTS}/failed_${name.replace(/\W+/g, '_')}_${i}.png` }).catch(() => {})
    throw e
  } finally { await Promise.all(mine.map((b) => b.kill().catch(() => {}))) } })
}

/** A page signed in as a user. It fails on console errors, policy violations, and requests to anywhere else. */
export async function open(user, { width = 1280, height = 900, theme = 'light', fresh = false } = {}) {
  // A browser of its own for every page, so that nothing carries over.
  const server = await chromium.launchServer({ executablePath: process.env.CHROMIUM, args })
  scope.getStore()?.push(server)
  const browser = await chromium.connect(server.wsEndpoint())
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: env.url, viewport: { width, height }, colorScheme: theme, reducedMotion: 'reduce', storageState: fresh ? undefined : states[user], hasTouch: width < 500, acceptDownloads: true })
  const page = await ctx.newPage()
  const problems = []
  page.on('console', (m) => { if (m.type() === 'error' && !/status of (4\d\d)/.test(m.text())) problems.push(m.text()) })
  page.on('pageerror', (e) => problems.push(String(e)))
  page.on('request', (r) => { if (!r.url().startsWith(env.url) && !r.url().startsWith('data:') && !r.url().startsWith('blob:')) problems.push('request to ' + r.url()) })
  page.problems = problems
  server.page = page
  page.done = () => server.kill().catch(() => {})
  page.setDefaultTimeout(15000)
  if (user && (fresh || !states[user])) {
    await page.goto('/')
    await page.getByLabel('Username').fill(user)
    await page.getByLabel('Password').fill(user === 'breakglass' ? env.breakglass : 'pw-' + user)
    await page.getByRole('button', { name: 'Sign in' }).click()
    await page.getByRole('button', { name: /^Account/ }).waitFor()
    if (!fresh) states[user] = await ctx.storageState()
  }
  return page
}

export async function settled(page) {
  await page.waitForFunction(() => document.querySelector('h1, label') && !document.querySelector('.animate-pulse'), null, { timeout: 15000 })
  await page.waitForTimeout(150)
}

export async function audit(page, off = []) {
  const r = await new AxeBuilder({ page }).disableRules(off).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']).analyze()
  return r.violations.map((v) => `${v.id} (${v.impact}): ${v.help}: ${v.nodes.slice(0, 3).map((n) => n.target.join(' ') + ' ' + (n.any[0]?.message ?? n.all[0]?.message ?? '')).join(' | ')}`)
}

/** How far the page itself scrolls sideways. Tables scroll on their own. */
export const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
