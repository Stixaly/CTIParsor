// Captures the screens of docs/tutorial/first-report.md on a running CTIParsor.
//
//   BASE_URL=http://127.0.0.1:8000 node scripts/capture_tutorial.mjs OUT_DIR
//
// It imports docs/tutorial/sample-report.txt, then takes the five screens in
// order.  Use a throwaway database: the run adds a report and decides one row.
// Needs frontend/node_modules (npm ci) and Playwright's Chromium.
import { mkdirSync } from 'node:fs'
import { createRequire } from 'node:module'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const { chromium } = createRequire(path.join(ROOT, 'frontend', 'package.json'))('@playwright/test')
const base = process.env.BASE_URL ?? 'http://127.0.0.1:8000'
const out = path.resolve(process.argv[2] ?? 'tutorial-captures')
const REPORT = path.join(ROOT, 'docs', 'tutorial', 'sample-report.txt')
mkdirSync(out, { recursive: true })

const browser = await chromium.launch()
const page = await browser.newPage({ baseURL: base, viewport: { width: 1440, height: 900 }, colorScheme: 'light' })
page.setDefaultTimeout(30_000)
const shot = async name => {
  await page.waitForTimeout(800)                       // a transition, a layout, a font
  await page.screenshot({ path: path.join(out, `${name}.png`) })
}
const api = async route => (await page.request.get(`/api${route}`)).json()

await page.goto('/dashboard')
await page.getByRole('button', { name: 'New report', exact: true }).click()
const dialog = page.getByRole('dialog', { name: 'New report' })
const chooser = page.waitForEvent('filechooser')
await dialog.getByRole('button', { name: 'Browse files…' }).click()
await (await chooser).setFiles(REPORT)
await dialog.getByRole('radiogroup', { name: 'TLP marking' }).getByRole('radio', { name: 'CLEAR', exact: true }).click()
await dialog.getByRole('radiogroup', { name: 'PAP marking' }).getByRole('radio', { name: 'WHITE', exact: true }).click()
await shot('1-import')
await dialog.getByRole('button', { name: 'Create job' }).click()

let job
for (const until = Date.now() + 3_600_000; ;) {
  job = (await api('/jobs')).find(j => j.original_filename === 'sample-report.txt')
  if (job && job.status !== 'processing' && job.status !== 'queued') break
  if (Date.now() > until) throw new Error('the report did not finish its run')
  await page.waitForTimeout(2_000)
}
if (job.status !== 'for_review') throw new Error(`the run ended ${job.status}`)

await page.goto(`/review/${job.id}`)
await page.locator('[data-marg-id]').first().waitFor()
await shot('2-review')

// One name, its card next to the sentence it comes from.  Which rows are left to
// confirm is drawn at random (the control sample): this one may be accepted already.
const chosen = (await api(`/jobs/${job.id}/entities`)).find(row => row.value === 'China Chopper')
if (!chosen) throw new Error('the report no longer gives China Chopper')
const card = page.locator(`[data-marg-id="${chosen.id}"]`)
await card.getByText(chosen.value, { exact: true }).first().click()
if (chosen.accepted !== true) await card.getByTitle('Accept (A)').click()
const alignLeft = () => page.evaluate(() => {
  for (const el of document.querySelectorAll('*')) if (el.scrollLeft) el.scrollLeft = 0
})
await alignLeft()
await shot('3-decide')

await page.getByRole('button', { name: /^Complete Review/ }).click()
await page.getByRole('button', { name: 'Download STIX', exact: true }).waitFor({ timeout: 300_000 })
await alignLeft()
await shot('4-bundle')
await page.goto(`/graph/${job.id}`)
await page.waitForTimeout(6_000)                       // the graph settles
await shot('5-graph')
await browser.close()
console.log(JSON.stringify({ job: job.id, accepted: chosen.value, out }))
