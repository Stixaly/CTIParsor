// The triage table view of the review page (#718): axe-clean, driven from the
// keyboard alone (filter → select all shown → bulk), bulk acting on the
// filtered selection only, and a refused PATCH signalled without changing the
// server's copy.  With --auth local, the reader gets the read-only table and a
// direct write is refused 403.
import { expect, test } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import {
  attach, entities, findJob, fixture, markings, openNewReport, progressDialog,
  recordDialogs, settledStatus, tabTo, uniqueName,
} from './journey'
import { entityRows, signIn, uploadReport, whoAmI } from './auth'

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']

test('the triage table: axe-clean, keyboard bulk over the filtered rows, refused PATCH signalled', async ({ page, request }) => {
  // This journey signs in as nobody: it runs in the no-auth run (--network-guard),
  // not in the --auth local one.
  test.skip(!!process.env.E2E_AUTH, 'runs in the no-auth run (check_browser_e2e.sh --network-guard)')
  const alerts = recordDialogs(page)
  const name = uniqueName('triage', '.txt')

  await page.goto('/dashboard')
  const dialog = await openNewReport(page)
  await attach(page, dialog.getByRole('button', { name: 'Browse files…' }),
    { name, mimeType: 'text/plain', buffer: fixture('sample_report.txt') })
  await markings(dialog).tlp('CLEAR').click()
  await markings(dialog).pap('WHITE').click()
  await dialog.getByRole('button', { name: 'Create job' }).click()
  await expect(progressDialog(page)).toBeVisible()
  const job = await findJob(request, name)
  expect(await settledStatus(request, job.id)).toBe('for_review')

  await page.goto(`/review/${job.id}`)
  await expect(page.getByRole('button', { name: /^Complete Review/ })).toBeVisible()

  // The table lists every entity of the report.
  const rows = await entities(request, job.id)
  const pending = rows.filter(e => e.accepted === null)
  expect(pending.length, 'rows left pending for the analyst').toBeGreaterThanOrEqual(2)
  await page.getByRole('button', { name: 'Table', exact: true }).click()
  await expect(page.locator('.tt-wrap tbody tr[data-row-id]')).toHaveCount(rows.length)

  // axe on the table itself (WCAG 2.1 A/AA): no serious or critical violation.
  const audit = async () => {
    await page.waitForFunction(() => document.getAnimations()
      .every(a => a.playState !== 'running' || a.effect?.getComputedTiming().iterations === Infinity))
    const { violations } = await new AxeBuilder({ page }).include('.tt-wrap').withTags(TAGS).analyze()
    const blocking = violations.filter(v => v.impact === 'serious' || v.impact === 'critical')
    expect(blocking.map(v => `${v.id}: ${v.nodes.map(n => n.target.join(' ')).join(', ')}`), 'axe violations in .tt-wrap').toEqual([])
  }
  await audit()

  // Keyboard only from here: filter to the pending rows, select all shown, accept.
  await page.getByLabel('Filter by state').selectOption('pending')
  await expect(page.locator('.tt-wrap tbody tr[data-row-id]')).toHaveCount(pending.length)
  await tabTo(page, page.getByRole('checkbox', { name: 'Select all shown rows' }))
  await page.keyboard.press('Space')
  await expect(page.getByRole('status').first())
    .toContainText(`${pending.length} of ${pending.length} shown rows selected`)
  await tabTo(page, page.getByRole('button', { name: 'Accept selected' }))
  await page.keyboard.press('Enter')
  await expect.poll(async () => (await entities(request, job.id)).filter(e => e.accepted === null)).toHaveLength(0)

  // A bulk acts on the filtered selection only: reject the one domain row.
  const domain = rows.find(e => e.entity_type === 'domain')
  expect(domain, 'the sample report has a domain row').toBeDefined()
  await page.getByLabel('Filter by state').selectOption('all')
  await page.getByLabel('Filter rows by text').fill(domain!.value)
  await expect(page.locator('.tt-wrap tbody tr[data-row-id]')).toHaveCount(1)
  await page.getByRole('checkbox', { name: 'Select all shown rows' }).check()
  await page.getByRole('button', { name: 'Reject selected' }).click()
  await expect.poll(async () => (await entities(request, job.id)).find(e => e.id === domain!.id)?.accepted).toBe(false)

  await audit()

  // A refused PATCH is signalled (banner + alert) and the server's copy is unchanged.
  const url = `**/api/jobs/${job.id}/entities/*`
  await page.route(url, route => {
    if (route.request().method() === 'PATCH') {
      void route.fulfill({ status: 403, contentType: 'application/json', body: JSON.stringify({ detail: 'analyst role required' }) })
    } else {
      void route.continue()
    }
  })
  const ip = rows.find(e => e.entity_type === 'ipv4')
  expect(ip, 'the sample report has an ipv4 row').toBeDefined()
  await page.getByLabel('Filter rows by text').fill(ip!.value)
  await expect(page.locator('.tt-wrap tbody tr[data-row-id]')).toHaveCount(1)
  await page.getByRole('checkbox', { name: 'Select all shown rows' }).check()
  await page.getByRole('button', { name: 'Reject selected' }).click()
  // The page can hold more than one role="alert"; the write-failure banner is the one naming the save failure.
  const banner = page.getByRole('alert').filter({ hasText: /not saved/ })
  await expect(banner).toBeVisible()
  await expect(banner).toContainText(/not saved/)
  // the row was accepted above; the refused reject leaves it accepted server-side
  await expect.poll(async () => (await entities(request, job.id)).find(e => e.id === ip!.id)?.accepted).toBe(true)
  expect(alerts.some(a => a.includes('not saved')), 'the page alerted the failed write').toBe(true)
  await page.unroute(url)
  expect(alerts.filter(a => !a.includes('not saved')), 'no other alert on the way').toEqual([])
})

test('a reader gets the read-only table; a direct write is refused 403', async ({ browser }) => {
  test.skip(process.env.E2E_AUTH !== 'local', 'needs scripts/check_browser_e2e.sh --auth local')
  const analystContext = await browser.newContext()
  const readerContext = await browser.newContext()
  const analyst = await analystContext.newPage()
  const reader = await readerContext.newPage()
  try {
    await signIn(analyst, 'analyst')
    const name = uniqueName('triage-reader', '.txt')
    const job = await uploadReport(analystContext, name)
    const rows = await entityRows(analystContext.request, job)
    const pending = rows.find(e => e.accepted === null)
    expect(pending, 'the report has a row left pending').toBeDefined()

    await signIn(reader, 'reader')
    const writes: string[] = []
    reader.on('request', req => { if (req.method() !== 'GET') writes.push(`${req.method()} ${new URL(req.url()).pathname}`) })
    await reader.goto(`/review/${job}`)
    await reader.getByRole('button', { name: 'Table', exact: true }).click()
    await expect(reader.locator('.tt-wrap tbody tr[data-row-id]').first()).toBeVisible()
    // read-only: no selection checkbox, no bulk bar, no row action — but state and copy stay
    await expect(reader.locator('.tt-wrap input[type="checkbox"]')).toHaveCount(0)
    await expect(reader.getByRole('button', { name: 'Accept selected' })).toHaveCount(0)
    await expect(reader.locator('.tt-wrap .tt-actions')).toHaveCount(0)
    await expect(reader.locator('.tt-wrap .tt-copy').first()).toBeVisible()
    await expect(reader.locator('.tt-wrap .tt-state').first()).toBeVisible()
    expect(writes, 'the reader browsed the table without a write').toEqual([])

    // A direct write is refused by the server: 403, and the row is unchanged.
    const { csrf_token } = await whoAmI(readerContext.request)
    const refused = await readerContext.request.patch(`/api/jobs/${job}/entities/${pending!.id}`, {
      headers: { 'X-CSRF-Token': csrf_token ?? '' }, data: { accepted: true },
    })
    expect(refused.status()).toBe(403)
    expect(JSON.stringify(await refused.json())).toContain('analyst role')
    expect((await entityRows(readerContext.request, job)).find(e => e.id === pending!.id)?.accepted).toBeNull()
  } finally {
    await analystContext.close()
    await readerContext.close()
  }
})
