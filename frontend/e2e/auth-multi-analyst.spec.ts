import { expect, test } from '@playwright/test'
import { signIn, uploadReport, USERS, whoAmI } from './auth'
import { entities, entity, entityCard, expectStixBundle, getJob, JOB_TIMEOUT, uniqueName } from './journey'

test.skip(process.env.E2E_AUTH !== 'local', 'needs scripts/check_browser_e2e.sh --auth local')
test.use({ trace: 'off', screenshot: 'off', video: 'off' }) // Keep the sign-in credentials out of artifacts.

test('two analysts review the same report and the reader sees both decisions and the final bundle', async ({ browser }) => {
  const a = await browser.newContext()
  const b = await browser.newContext()
  const reader = await browser.newContext()
  try {
    const [pageA, pageB, pageReader] = await Promise.all([a.newPage(), b.newPage(), reader.newPage()])
    await Promise.all([signIn(pageA, 'analyst'), signIn(pageB, 'analyst-b'), signIn(pageReader, 'reader')])
    for (const [context, username, role] of [
      [a, USERS.analyst, 'analyst'],
      [b, USERS['analyst-b'], 'analyst'],
      [reader, USERS.reader, 'reader'],
    ] as const) {
      const { username: actualUsername, role: actualRole } = await whoAmI(context.request)
      expect([actualUsername, actualRole]).toEqual([username, role])
    }
    const job = await uploadReport(a, uniqueName('auth-multi-analyst', '.txt'))
    const rows = await entities(a.request, job)
    const accepted = entity(rows, 'APT29', 'threat_actor')
    const rejected = entity(rows, 'update-service.net', 'domain')
    expect(accepted.accepted).toBeNull()
    expect(rejected.accepted).toBe(true)

    await Promise.all([pageA, pageB, pageReader].map(page => page.goto(`/review/${job}`)))
    await Promise.all([
      entityCard(pageA, accepted.id).getByTitle('Accept (A)').click(),
      entityCard(pageB, rejected.id).getByTitle('Reject (R)').click(),
    ])
    await expect.poll(async () => {
      const current = await entities(reader.request, job)
      return [entity(current, accepted.value).accepted, entity(current, rejected.value).accepted]
    }).toEqual([true, false])

    await Promise.all([pageA, pageB, pageReader].map(page => page.reload()))
    for (const page of [pageA, pageB, pageReader]) {
      await expect(entityCard(page, accepted.id)).toHaveClass(/\baccepted\b/)
      await expect(entityCard(page, rejected.id)).toHaveClass(/\brejected\b/)
    }

    await pageA.getByRole('button', { name: /^Complete Review/ }).click()
    await expect(pageA.getByRole('button', { name: 'Download STIX', exact: true })).toBeVisible({ timeout: JOB_TIMEOUT })
    expect((await getJob(reader.request, job)).status).toBe('completed')
    const response = await reader.request.get(`/api/jobs/${job}/bundle`)
    expect(response.status()).toBe(200)
    expect(response.headers()['x-bundle-validation']).toBe('validated')
    const bundle = expectStixBundle(await response.json())
    expect(bundle.objects.filter(o => o.type === 'intrusion-set' && o.name === accepted.value)).toHaveLength(1)
    expect(bundle.objects.filter(o => o.value === rejected.value)).toHaveLength(0)
    const literals = bundle.objects.flatMap(o => typeof o.pattern === 'string'
      ? [...o.pattern.matchAll(/'((?:[^'\\]|\\.)*)'/g)].map(match => match[1])
      : [])
    expect(literals).not.toContain(rejected.value)
  } finally {
    await Promise.all([a.close(), b.close(), reader.close()])
  }
})
