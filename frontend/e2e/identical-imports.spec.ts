import { expect, test } from '@playwright/test'
import {
  attach, closeProgress, findJob, markings, openNewReport, reportFixture, settledStatus, uniqueName, type Job,
} from './journey'

test('open, force, or cancel an identical report, with the stored filename rendered as text', async ({ page, request }) => {
  const firstName = uniqueName('<img src=x data-untrusted-report>', '.txt')
  const copyTitle = uniqueName('forced-copy', '')
  const canceledTitle = uniqueName('canceled-copy', '')
  const text = reportFixture(copyTitle, 'sample_report.txt').toString('utf8').replace(/\r\n?/g, '\n')

  const submit = async (title: string, tlp: string, pap: string, upload = false) => {
    const form = await openNewReport(page)
    if (upload) {
      await attach(page, form.getByRole('button', { name: 'Browse files…' }),
        { name: title, mimeType: 'text/plain', buffer: Buffer.from(text) })
    } else {
      await form.getByPlaceholder(/^Paste the report text/).fill(text)
      await form.getByPlaceholder(/^Title \(optional\)/).fill(title)
    }
    await markings(form).tlp(tlp).click()
    await markings(form).pap(pap).click()
    await form.getByRole('button', { name: 'Create job' }).click()
    await expect(form).toBeHidden()
    return page.getByRole('dialog', { name: 'Identical report found' })
  }

  await page.goto('/dashboard')
  await submit(firstName, 'GREEN', 'GREEN', true)
  await closeProgress(page)
  const original = await findJob(request, firstName)
  expect(await settledStatus(request, original.id)).toBe('for_review')

  const conflict = await submit(copyTitle, 'CLEAR', 'WHITE')
  await expect(conflict.getByText(firstName, { exact: true })).toBeVisible()
  await expect(conflict.locator('[data-untrusted-report]')).toHaveCount(0)
  await expect(conflict.getByText('GREEN → CLEAR (requested)')).toBeVisible()
  await expect(conflict.getByText('GREEN → WHITE (requested)')).toBeVisible()
  await expect(conflict.getByRole('button', { name: 'Cancel' })).toBeFocused()
  await page.keyboard.press('Shift+Tab')
  const open = conflict.getByRole('link', { name: /Open existing report/ })
  await expect(open).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(new RegExp(`/review/${original.id}$`))
  const jobs = async () => (await (await request.get('/api/jobs')).json()) as Job[]
  expect((await jobs()).some(job => job.original_filename.startsWith(`${copyTitle}.`))).toBe(false)

  await page.goto('/dashboard')
  await submit(copyTitle, 'CLEAR', 'WHITE')
  const create = conflict.getByRole('button', { name: 'Analyze anyway' })
  await create.click()
  await expect(conflict).toBeHidden()
  await closeProgress(page)
  const [copy] = (await jobs()).filter(job => job.original_filename.startsWith(`${copyTitle}.`))
  expect(copy?.id).toBeTruthy()
  expect(copy.id).not.toBe(original.id)

  await submit(canceledTitle, 'CLEAR', 'WHITE')
  await expect(conflict.getByText('2 reports have identical content.', { exact: false })).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(conflict).toBeHidden()
  await expect(page.getByRole('button', { name: 'New report', exact: true })).toBeFocused()
  expect((await jobs()).some(job => job.original_filename.startsWith(`${canceledTitle}.`))).toBe(false)
})
