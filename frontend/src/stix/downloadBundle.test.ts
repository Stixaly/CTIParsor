import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { downloadBundle, bundleFilename } from './downloadBundle'

const api = vi.hoisted(() => ({
  fetchBundleWithVerdict: vi.fn(),
  fetchBundleStatus: vi.fn(),
}))
vi.mock('../api/client', async (orig) => ({ ...(await orig<object>()), ...api }))

beforeEach(() => {
  api.fetchBundleStatus.mockReset().mockResolvedValue({ review_revision: 1, bundle_review_revision: 1, bundle_stale: false })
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

describe('downloadBundle — a stored bundle older than the review (#1360)', () => {
  beforeEach(() => {
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    api.fetchBundleStatus.mockResolvedValue({ review_revision: 4, bundle_review_revision: 3, bundle_stale: true })
  })

  it('downloads nothing when the analyst declines', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    expect(await downloadBundle('job-1', 'report.pdf')).toBeNull()
    expect(confirm.mock.calls[0][0]).toMatch(/older than your review/)
    expect(api.fetchBundleWithVerdict).not.toHaveBeenCalled()
  })

  it('downloads it when the analyst confirms', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    expect(await downloadBundle('job-1', 'report.pdf')).toBe('validated')
  })

  it('asks nothing for an export named by its mode, which is built from the current rows', async () => {
    const confirm = vi.spyOn(window, 'confirm')
    expect(await downloadBundle('job-1', 'report.pdf', 'reviewed_only')).toBe('validated')
    expect(confirm).not.toHaveBeenCalled()
  })
})

describe('downloadBundle — the freshness check fails (#1529)', () => {
  beforeEach(() => {
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    api.fetchBundleStatus.mockRejectedValue(new Error('500'))
  })

  it('says the freshness is unknown, and downloads nothing when the analyst declines', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    expect(await downloadBundle('job-1', 'report.pdf')).toBeNull()
    expect(confirm.mock.calls[0][0]).toMatch(/Could not check/)
    expect(confirm.mock.calls[0][0]).not.toMatch(/older than your review/)
    expect(api.fetchBundleWithVerdict).not.toHaveBeenCalled()
  })

  it('downloads it when the analyst confirms', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    expect(await downloadBundle('job-1', 'report.pdf')).toBe('validated')
  })
})

describe('bundleFilename', () => {
  it('strips the extension and appends the mode suffix', () => {
    expect(bundleFilename('Report.PDF')).toBe('Report_stix.json')
    expect(bundleFilename('report.pdf', 'reviewed_only')).toBe('report_stix_accepted_only.json')
    expect(bundleFilename('report.pdf', 'human_only')).toBe('report_stix_human_reviewed.json')
  })

  it('falls back to "bundle" for a blank or extension-only name (#630)', () => {
    expect(bundleFilename('')).toBe('bundle_stix.json')
    expect(bundleFilename('.pdf')).toBe('bundle_stix.json')
    expect(bundleFilename(null)).toBe('bundle_stix.json')
  })
})
