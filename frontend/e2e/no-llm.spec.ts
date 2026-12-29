// The first-run journey without an LLM (issue #939, ADR-0112): the e2e stack of
// scripts/check_browser_e2e.sh runs with `env -i`, no key and Stage 3 among
// PIPELINE_DISABLED_STAGES — exactly a fresh install with no LLM configured.  The
// journey reads in one screen that the LLM stage did not run, what the result is
// missing, and how to enable it: the diagnostic route, the dashboard banner, the
// report's banner and the Installation page.
import { expect, test } from '@playwright/test'
import {
  attach, closeProgress, findJob, kanbanCard, markings, openNewReport, reportFixture, settledStatus, uniqueName,
} from './journey'

test('a fresh install says the LLM stage did not run, and how to enable it', async ({ page, request }) => {
  // The diagnostic route answers, and carries no secret: no key, no base URL.
  const diagRes = await request.get('/api/llm/diagnostic')
  expect(diagRes.ok()).toBeTruthy()
  const raw = await diagRes.text()
  const diag = JSON.parse(raw)
  expect(diag.provider).toBe('anthropic')
  expect(diag.provider_configured).toBe(false)
  expect(diag.missing).toContain('ANTHROPIC_API_KEY')
  expect(diag.stage3.would_run).toBe(false)
  expect(diag.stage3.reasons.length).toBeGreaterThan(0)
  expect(raw).not.toContain('://')
  expect(diag.configuration_doc).toBe('docs/configuration.md#qualified-for-10')

  // The dashboard says it in one screen, with the link to the Installation page.
  await page.goto('/dashboard')
  await expect(page.getByRole('heading', { name: 'Threat reports' })).toBeVisible()
  const banner = page.getByRole('alert').filter({ hasText: 'No LLM is configured' })
  await expect(banner).toBeVisible()
  await expect(banner.getByRole('link', { name: 'Installation status' })).toBeVisible()
  await expect(banner).toContainText('Technique selection, LLM relationships and figure reading did not run')

  // Import one report and let its run end: the stage report records Stage 3 skipped,
  // and the job carries its run config.
  const name = uniqueName('no-llm', '.txt')
  const dialog = await openNewReport(page)
  await attach(page, dialog.getByRole('button', { name: 'Browse files…' }),
    { name, mimeType: 'text/plain', buffer: reportFixture(name, 'sample_report.txt') })
  await markings(dialog).tlp('CLEAR').click()
  await markings(dialog).pap('WHITE').click()
  await dialog.getByRole('button', { name: 'Create job' }).click()
  await expect(dialog).toBeHidden()
  await closeProgress(page)

  const job = await findJob(request, name)
  expect(await settledStatus(request, job.id)).toBe('for_review')
  const detail = await (await request.get(`/api/jobs/${job.id}`)).json()
  const stage3 = (detail.stages ?? []).find((s: { stage: string }) => s.stage === '3')
  expect(stage3, 'Stage 3 in the stage report').toBeTruthy()
  expect(stage3.status).toBe('skipped')
  expect(detail.run_config, 'the run config').toBeTruthy()
  expect(detail.run_config.env.LLM_PROVIDER ?? 'anthropic').toBeTruthy()

  // The report's page carries the banner too, with the run's own reason.
  const card = kanbanCard(page, name)
  await expect(card.getByRole('button', { name: 'Analyse' })).toBeVisible({ timeout: 15_000 })
  await card.getByRole('button', { name: 'Analyse' }).click()
  await expect(page).toHaveURL(new RegExp(`/review/${job.id}$`))
  const reportBanner = page.getByRole('alert').filter({ hasText: 'processed without an LLM' })
  await expect(reportBanner).toBeVisible()
  await expect(reportBanner).toContainText('Technique selection, LLM relationships and figure reading did not run')

  // The run's details are one folded line, and the empty relationship rail is folded:
  // half of the 900 px window is left to the report (it was 270 px).
  const details = page.locator('details.run-details:not(.source-info)')
  await expect(details.locator('summary')).toContainText(/stages skipped .*run configuration.*volumes of [0-9]+ stages/)
  await expect(page.getByRole('button', { name: 'Expand relationships' })).toBeVisible()
  const visibleReport = await page.evaluate(() =>
    document.querySelector('.rel-rail')!.getBoundingClientRect().top
    - document.querySelector('.stage-wrapper')!.getBoundingClientRect().top)
  expect(visibleReport).toBeGreaterThanOrEqual(450)

  // One click shows all three.
  await details.locator('summary').click()
  for (const name of ['Skipped stages', 'Run configuration', 'Stage volumes']) {
    await expect(details.getByRole('region', { name, exact: true })).toBeVisible()
  }

  // The Installation page reads the route: what is skipped and why, the qualified
  // configuration to copy, the link to docs/configuration.md.
  await reportBanner.getByRole('link', { name: 'Installation status' }).click()
  await expect(page).toHaveURL(/\/install$/)
  await expect(page.getByRole('heading', { name: 'Installation status' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'LLM enrichment (Stage 3)' })).toBeVisible()
  await expect(page.getByText('not configured', { exact: true })).toBeVisible()
  await expect(page.getByText(/missing: ANTHROPIC_API_KEY/).first()).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Figure reading (Stage 1f)' })).toBeVisible()
  await expect(page.getByRole('heading', { name: /Network egress for the default marking/ })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Qualified configuration (ADR-0159)' })).toBeVisible()
  await expect(page.getByText(/LLM_PROVIDER=vllm/)).toBeVisible()
  await expect(page.getByRole('link', { name: 'docs/configuration.md#qualified-for-10' }))
    .toHaveAttribute('href', /docs\/configuration\.md#qualified-for-10$/)
})
