// #1396 — a word selected with the mouse in the Text view: the occurrence the
// analyst chose is the one the server cites, the page marks, and the bundle
// carries once the review is complete.
import { expect, test } from '@playwright/test'
import {
  attach, expectStixBundle, findJob, getJob, markings, openNewReport, progressDialog, recordDialogs, settledStatus,
  uniqueName, type Entity,
} from './journey'

type Mention = { start: number; end: number; sentence: string }

test('the selected occurrence stays the proof, from the page to the bundle', async ({ page, request }) => {
  test.skip(!!process.env.E2E_AUTH, 'runs in the no-auth run (check_browser_e2e.sh)')
  const alerts = recordDialogs(page)
  const name = uniqueName('selection', '.txt')
  const text = `Zorvexal was seen first in May.\n\nÉté 𝒜𝒜, the loader calls evil[.]example.com daily. `
    + `Then Zorvexal came back in June.\n\nThe host is 192.0.2.10.\n\nTest copy: ${name}`

  await page.goto('/dashboard')
  const dialog = await openNewReport(page)
  await attach(page, dialog.getByRole('button', { name: 'Browse files…' }),
    { name, mimeType: 'text/plain', buffer: Buffer.from(text) })
  await markings(dialog).tlp('CLEAR').click()
  await markings(dialog).pap('WHITE').click()
  await dialog.getByRole('button', { name: 'Create job' }).click()
  await expect(progressDialog(page)).toBeVisible()
  const job = await findJob(request, name)
  expect(await settledStatus(request, job.id)).toBe('for_review')

  await page.goto(`/review/${job.id}`)
  const piece = page.locator('article.doc [data-start]', { hasText: 'Then Zorvexal came back' })
  await piece.scrollIntoViewIfNeeded()
  // A double click on the second occurrence, where the browser drew it.
  const at = await piece.evaluate(el => {
    const range = document.createRange()
    const start = el.textContent!.indexOf('Zorvexal')
    range.setStart(el.firstChild!, start)
    range.setEnd(el.firstChild!, start + 'Zorvexal'.length)
    const box = range.getBoundingClientRect()
    return { x: box.left + box.width / 2, y: box.top + box.height / 2 }
  })
  await page.mouse.dblclick(at.x, at.y)
  const filter = page.getByPlaceholder('Filter types…')
  await filter.fill('Malware')
  await filter.press('Enter')

  const created = async () => {
    const res = await request.get(`/api/jobs/${job.id}/entities`)
    return ((await res.json()) as Array<Entity & { mentions: Mention[] }>).find(e => e.value === 'Zorvexal')
  }
  await expect.poll(async () => (await created())?.mentions.length).toBe(2)
  const report = ((await (await request.get(`/api/jobs/${job.id}`)).json()) as { report_text: string }).report_text
  const characters = [...report]
  const chosen = (await created())!.mentions[0]
  expect(characters.slice(chosen.start, chosen.end).join('')).toBe('Zorvexal')
  expect(characters.slice(0, chosen.start).join('')).toMatch(/daily\. Then $/)
  expect(chosen.sentence).toBe('Then Zorvexal came back in June.')

  // Reloaded, the page marks both occurrences, on the right letters.
  await page.reload()
  const id = (await created())!.id
  await expect(page.locator(`mark[data-eid="${id}"]`)).toHaveText(['Zorvexal', 'Zorvexal'])

  await page.getByRole('button', { name: /^Complete Review/ }).click()
  // Until then, the bundle served is the one of the run, before the analyst's entity.
  await expect.poll(async () => (await getJob(request, job.id)).status, { timeout: 60_000 }).toBe('completed')
  const bundle = expectStixBundle(await (await request.get(`/api/jobs/${job.id}/bundle`)).json())
  const malware = bundle.objects.filter(o => o.type === 'malware' && o.name === 'Zorvexal')
  expect(malware).toHaveLength(1)
  expect((malware[0].x_ctiparsor_mentions as Mention[])[0]).toMatchObject({ start: chosen.start, end: chosen.end })
  expect(alerts).toEqual([])
})
