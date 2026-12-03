// SPDX-License-Identifier: Apache-2.0

// Every page, for every kind of user that has it, on a desktop and on a phone,
// in light and dark: accessible, without sideways scrolling, errors or policy
// violations, and without a single request to another server.
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { audit, env, open, scene, overflow, P, settled } from './kit.mjs'

const shots = process.env.SHOTS
const platform = ['projects', 'roles', 'registries', 'databases', 'signing', 'policies', 'cache', 'firewall', 'audit'].map((p) => '/platform/' + p)
const project = ['', '/risks', '/risks?tab=whitelist', '/images', '/rules', '/rules/new', '/pushes']
const settings = ['general', 'members', 'policies', 'notifications'].map((t) => '/settings?tab=' + t)
const plan = { olivia: [...project, ...settings].map((p) => P + p).concat('/account', '/nowhere'), breakglass: platform, rita: ['/decisions', P + '/risks?tab=whitelist', P + '/settings'], rose: [P, P + '/rules'], audrey: ['/'] }
const views = [{ width: 1280, height: 900 }, { width: 390, height: 844 }]

async function check(page, name, off) {
  await settled(page)
  if (shots) fs.mkdirSync(shots, { recursive: true }), await page.screenshot({ path: `${shots}/${name.replace(/[^a-z0-9]+/gi, '_')}.png`, fullPage: true })
  const bad = await audit(page, off)
  const wide = await overflow(page)
  if (wide > 0) bad.push(`the page scrolls sideways by ${wide}px`)
  assert.deepEqual([...bad, ...page.problems], [], name)
  assert.equal(await page.evaluate(() => window.xss), undefined, 'script injected through data')
}

for (const theme of ['light', 'dark']) for (const v of views) {
  const label = `${theme} ${v.width}`
  scene(`sign-in ${label}`, async () => { const page = await open(null, { ...v, theme }); await page.goto('/'); await page.getByLabel('Username').waitFor(); await check(page, `login ${label}`); await page.done() })
  for (const [user, paths] of Object.entries(plan)) for (const path of paths) scene(`${user} ${path.replace(env.project, 'P')} ${label}`, async () => {
    const page = await open(user, { ...v, theme })
    await page.goto(path)
    await page.locator('h1').first().waitFor()
    await check(page, `${user} ${path.replace(env.project, 'P')} ${label}`)
    await page.done()
  })
  scene(`details and dialogs ${label}`, async () => {
    const page = await open('olivia', { ...v, theme })
    const visit = async (path, link, name) => { await page.goto(P + path); await settled(page); await page.locator(`#main a[href*="${link}"]`).first().click(); await page.locator('h1').first().waitFor(); await check(page, `${name} ${label}`) }
    await visit('/images?q=blocked', '/images/', 'image')
    await page.getByRole('tab', { name: 'SBOM' }).click(); await check(page, `sbom ${label}`)
    await visit('/images?q=app', '/images/', 'chart')
    await visit('/risks?tab=whitelist', '/risks/', 'risk')
    await visit('/rules', '/rules/', 'rule')
    await page.goto(P + '/images?q=blocked'); await settled(page)
    await page.getByRole('button', { name: /^Platforms and vulnerabilities of/ }).first().click(); await page.getByRole('region', { name: /^Vulnerabilities of/ }).first().waitFor(); await check(page, `image group ${label}`)
    await page.goto(P + '/risks'); await settled(page)
    await page.getByRole('button', { name: /^Assess/ }).first().click(); await page.getByRole('dialog').waitFor(); await check(page, `assess ${label}`)
    await page.keyboard.press('Escape'); await page.getByRole('dialog').waitFor({ state: 'detached' })
    await page.getByLabel(/^Select all/).first().check(); await page.getByRole('button', { name: /^Assess \d+ selected/ }).click(); await page.getByRole('dialog').getByLabel('Justification').waitFor(); await check(page, `assess many ${label}`)
    await page.keyboard.press('Escape'); await page.getByRole('dialog').waitFor({ state: 'detached' })
    await page.getByRole('button', { name: /^Account/ }).click(); // A menu floats outside the landmarks, and while it is open nothing else is reachable.
    await check(page, `menu ${label}`, ['region', 'page-has-heading-one']); await page.keyboard.press('Escape')
    await page.keyboard.press('/'); await page.getByRole('dialog').waitFor(); await page.getByRole('searchbox', { name: 'Search' }).last().fill('blocked'); await page.getByRole('dialog').getByText('hub/library/blocked', { exact: false }).first().waitFor(); await check(page, `search ${label}`); await page.keyboard.press('Escape')
    if (v.width < 500) { await page.getByRole('button', { name: 'Open the menu' }).click(); await page.getByRole('dialog').waitFor(); await check(page, `nav ${label}`) }
    await page.done()
    const admin = await open('breakglass', { ...v, theme })
    for (const [path, button, name] of [['/platform/registries', /^Edit hub|^Edit Registry hub/, 'registry'], ['/platform/registries', 'Add registry', 'add registry'], ['/platform/signing', 'Add key', 'add key'], ['/platform/signing', 'Edit team images', 'trust'], ['/platform/projects', 'New project', 'new project'], ['/platform/cache', 'Purge now', 'confirm']]) {
      await admin.goto(path); await settled(admin); await admin.getByRole('button', { name: button }).first().click(); await admin.getByRole('dialog').waitFor(); await check(admin, `${name} ${label}`)
    }
    await admin.done()
  })
}
