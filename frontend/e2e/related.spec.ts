import { randomBytes } from 'node:crypto'
import AxeBuilder from '@axe-core/playwright'
import { expect, test } from '@playwright/test'
import { settledStatus, uniqueName } from './journey'

test('open related reports from review and follow plain-text evidence with the keyboard', async ({ page, request }) => {
  const hash = randomBytes(32).toString('hex')
  const upload = async (name: string, context: string, digest: string) => {
    const response = await request.post('/api/upload', { multipart: {
      file: { name, mimeType: 'text/plain', buffer: Buffer.from(`${context}\n\nSHA-256: ${digest}\n`) },
      tlp_level: 'CLEAR',
      pap_level: 'WHITE',
    } })
    expect(response.ok()).toBeTruthy()
    const job = await response.json() as { job_id: string; filename: string }
    expect(await settledStatus(request, job.job_id)).toBe('for_review')
    return job
  }
  const source = await upload(uniqueName('related-source', '.txt'), 'An indicator was reported in a file.', hash)
  const target = await upload(uniqueName('<img src=x data-untrusted-related>', '.txt'),
    'An analyst observed this file indicator.', hash)
  expect(target.filename).toContain('<img')
  const unrelated = await upload(uniqueName('related-empty', '.txt'), 'A separate file indicator was reported.',
    randomBytes(32).toString('hex'))

  await page.goto(`/review/${source.job_id}`)
  const related = page.getByRole('link', { name: 'Related reports' })
  let releaseRequest: () => void = () => { throw new Error('Related request was not intercepted') }
  const delayed = new Promise<void>(resolve => { releaseRequest = resolve })
  await page.route(`**/api/jobs/${source.job_id}/related`, async route => {
    await delayed
    await route.abort()
  }, { times: 1 })
  await related.focus()
  await page.keyboard.press('Enter')
  await expect(page.getByRole('heading', { name: 'Related reports' })).toBeFocused()
  await expect(page.getByRole('status')).toHaveText('Loading related reports…')
  releaseRequest()
  await expect(page.getByRole('alert')).toHaveText('Could not compute related reports.')
  await page.getByRole('button', { name: 'Retry' }).click()
  await expect(page.getByRole('status')).toHaveText('Showing 1 related report.')
  const targetLink = page.getByRole('link', { name: target.filename, exact: true })
  await expect(targetLink).toBeVisible()
  await expect(page.locator('[data-untrusted-related]')).toHaveCount(0)
  await expect(page.getByText(hash, { exact: true })).toBeVisible()
  await expect(page.getByText('Shares 1 strong, 0 medium, and 0 weak values.')).toBeVisible()
  const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
  expect(violations.filter(finding => finding.impact === 'serious' || finding.impact === 'critical')).toEqual([])

  await page.getByRole('heading', { name: 'Related reports' }).focus()
  await page.keyboard.press('Tab')
  await expect(page.getByRole('link', { name: 'Back to report review' })).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(targetLink).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(new RegExp(`/review/${target.job_id}$`))
  await page.goto(`/related/${unrelated.job_id}`)
  await expect(page.getByRole('status')).toHaveText('No related reports found.')
})
