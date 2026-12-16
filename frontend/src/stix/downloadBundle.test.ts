import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { downloadBundle, bundleFilename } from './downloadBundle'

const api = vi.hoisted(() => ({
  fetchBundleWithVerdict: vi.fn(),
}))
vi.mock('../api/client', async (orig) => ({ ...(await orig<object>()), ...api }))

beforeEach(() => {
  api.fetchBundleWithVerdict.mockReset().mockResolvedValue({
    bundle: { id: 'bundle-1', type: 'bundle', objects: [] },
    validation: 'validated',
  })
  URL.createObjectURL = vi.fn(() => 'blob:test')
  URL.revokeObjectURL = vi.fn()
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('downloadBundle — the object URL is revoked even when the save click throws (#1098.3)', () => {
  it('still revokes the URL and removes the anchor when a.click() throws', async () => {
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => { throw new Error('save failed') })
    await expect(downloadBundle('job-1', 'report.pdf')).rejects.toThrow('save failed')
    await new Promise(r => setTimeout(r, 200))          // the deferred revocation
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:test')
    expect(document.querySelectorAll('a[download]')).toHaveLength(0)
  })

  it('revokes the URL after a normal click too, and returns the verdict', async () => {
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    const verdict = await downloadBundle('job-1', 'report.pdf', 'reviewed_only')
    expect(verdict).toBe('validated')
    expect(click).toHaveBeenCalledTimes(1)
    expect(api.fetchBundleWithVerdict).toHaveBeenCalledWith('job-1', 'reviewed_only')
    await new Promise(r => setTimeout(r, 200))
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:test')
  })
})

describe('bundleFilename', () => {
  it('strips the extension and appends the mode suffix', () => {
    expect(bundleFilename('Report.PDF')).toBe('Report_stix.json')
    expect(bundleFilename('report.pdf', 'reviewed_only')).toBe('report_stix_reviewed_only.json')
  })

  it('falls back to "bundle" for a blank or extension-only name (#630)', () => {
    expect(bundleFilename('')).toBe('bundle_stix.json')
    expect(bundleFilename('.pdf')).toBe('bundle_stix.json')
    expect(bundleFilename(null)).toBe('bundle_stix.json')
  })
})
