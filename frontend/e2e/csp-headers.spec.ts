// The UI's pages arrive with a Content-Security-Policy and the app runs under it
// without a single violation (issue #1235).  The policy is sent by the API itself,
// so the e2e serving (E2E_BASE_URL, plain HTTP, no nginx) has it too — the same
// header the nginx proxy would forward unchanged.  A violation would surface in
// the console as a "Refused to …" error; this journey asserts there is none while
// the dashboard boots and calls its API.  HSTS is deliberately absent here: the
// e2e port is plain HTTP, and only the proxy's TLS server sends it
// (docker/nginx/default.conf, checked by tests/test_issue_1235.py).
import { expect, test } from '@playwright/test'

test('the UI loads under its Content-Security-Policy with no violation', async ({ page }) => {
  const consoleErrors: string[] = []
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text())
  })
  page.on('pageerror', (err) => consoleErrors.push(String(err)))

  // The dashboard: its document is index.html served by the SPA fallback, and it
  // must carry the policy.
  const response = await page.goto('/dashboard')
  expect(response?.status()).toBe(200)
  const csp = response?.headers()['content-security-policy'] ?? ''
  expect(csp).toContain("default-src 'self'")
  expect(csp).toContain("script-src 'self'")
  expect(csp).toContain("object-src 'none'")
  expect(csp).toContain("frame-ancestors 'self'")
  // Direct mode is plain HTTP: HSTS is the proxy's alone.
  expect(response?.headers()['strict-transport-security']).toBeUndefined()

  // The app actually boots under the policy: the dashboard renders and its API
  // calls go through (connect-src 'self').
  await expect(page.getByRole('heading', { name: 'Threat reports' })).toBeVisible()

  // A deep link is served index.html by the SPA fallback, with the policy too.
  const deep = await page.goto('/search')
  expect(deep?.status()).toBe(200)
  expect(deep?.headers()['content-security-policy'] ?? '').toContain("default-src 'self'")
  await expect(page.getByRole('heading', { name: /search/i }).first()).toBeVisible({ timeout: 15_000 })

  // No CSP violation anywhere in the console: nothing was "Refused to …".
  const violations = consoleErrors.filter((text) => /content security policy|refused to/i.test(text))
  expect(violations, `console CSP violations: ${violations.join(' | ')}`).toEqual([])
})
