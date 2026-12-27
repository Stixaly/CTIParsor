// The script that counts the menus of a captured page (#983), run in Chromium on
// made pages.  It is read from pipeline/web_capture.py, so what is tested is what
// ships.  The refusal itself is in tests/test_ingestion_losses_983.py.
import { readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'

const SOURCE = readFileSync(new URL('../../pipeline/web_capture.py', import.meta.url), 'utf8')
const SCRIPT = /_FURNITURE_CHARS_JS = """(.*?)"""/s.exec(SOURCE)?.[1] ?? ''
const MENU = '<nav><ul>' + '<li>Products and services</li>'.repeat(30) + '</ul></nav>'
const TEXT = 'The group used a loader. '.repeat(20)

const PAGES: { name: string; html: string; menus: boolean }[] = [
  { name: 'menus and no article', html: `${MENU}<main></main><footer>Legal notice</footer>`, menus: true },
  { name: 'menus beside an article', html: `${MENU}<main><p>${TEXT}</p></main>`, menus: true },
  { name: 'a menu that is not displayed', html: `<nav style="display:none">${TEXT}</nav><p>${TEXT}</p>`, menus: false },
  { name: 'an article inside a header', html: `<header><main>${TEXT}</main></header>`, menus: false },
  { name: 'the header of an article', html: `<article><header>${TEXT}</header></article>`, menus: false },
]

for (const { name, html, menus } of PAGES) {
  test(`the menus of a captured page: ${name}`, async ({ page }) => {
    await page.setContent(`<html><body>${html}</body></html>`)
    const counted = await page.evaluate<number>(`(${SCRIPT})()`)
    const outside = (await page.innerText('body')).length - counted
    if (menus) expect(counted).toBeGreaterThan(600)
    else expect(counted).toBe(0)
    expect(outside >= 200).toBe(html.includes(TEXT))
  })
}
