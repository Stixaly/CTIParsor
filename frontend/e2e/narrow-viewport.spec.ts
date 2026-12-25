// The review page on a 1280×800 screen (#1276): no horizontal overflow, and the
// secondary actions, folded away below 1400 px, are reached from "More actions"
// with the keyboard alone.
import { expect, test } from '@playwright/test'
import { settledStatus, tabTo, uniqueName } from './journey'

test.use({ viewport: { width: 1280, height: 800 } })

test('the review page at 1280×800: no overflow, every secondary action in "More actions"', async ({ page, request }) => {
  // This journey signs in as nobody: it runs in the no-auth run, not in the --auth ones.
  test.skip(!!process.env.E2E_AUTH, 'runs in the no-auth run (check_browser_e2e.sh)')
  // Pasted text: every journey shares the 10 uploads a minute the API allows.
  const title = uniqueName('narrow', '')
  const res = await request.post('/api/ingest/text', { data: {
    title, text: `APT29 used WellMess against evil-c2-domain.example.\n\n${title}\n`, tlp_level: 'CLEAR', pap_level: 'WHITE',
  } })
  expect(res.status(), await res.text()).toBe(200)
  const { job_id } = await res.json() as { job_id: string }
  expect(await settledStatus(request, job_id)).toBe('for_review')

  await page.goto(`/review/${job_id}`)
  await expect(page.getByRole('button', { name: /^Complete Review/ })).toBeInViewport({ ratio: 1 })
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  expect(await overflow()).toBeLessThanOrEqual(0)

  const toggle = page.getByRole('button', { name: 'More actions' })
  await tabTo(page, toggle)
  await page.keyboard.press('Enter')
  await expect(toggle).toHaveAttribute('aria-expanded', 'true')
  const panel = page.getByRole('dialog', { name: 'More actions' })
  await expect(panel).toBeInViewport({ ratio: 1 })
  const actions = [
    'Graph', 'Coverage', 'Comparer', 'Relancer', 'Summary · MD', 'Summary · HTML',
    'Navigator layer · Enterprise', 'Navigator layer · Mobile', 'Navigator layer · ICS',
  ]
  for (const name of actions) await expect(panel.getByRole('button', { name, exact: true })).toBeVisible()
  await expect(panel.getByRole('button', { name: /^Detection rules/ })).toBeVisible()
  await expect(panel.getByRole('link', { name: 'Related reports' })).toBeVisible()
  expect(await overflow()).toBeLessThanOrEqual(0)

  // Tab goes into the panel; Escape closes it and gives the focus back.
  await page.keyboard.press('Tab')
  await expect(panel.getByRole('button', { name: 'Graph', exact: true })).toBeFocused()
  await page.keyboard.press('Escape')
  await expect(panel).toBeHidden()
  await expect(toggle).toBeFocused()
})
