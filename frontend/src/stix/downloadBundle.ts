import { fetchBundleWithVerdict } from '../api/client'
import type { ExportMode } from '../types'

/**
 * Build the download filename from the job's source filename: the extension is
 * stripped and `_stix.json` appended. A blank name, or one that is only an
 * extension (e.g. ".pdf"), falls back to "bundle" (#630) so the file never
 * ends up as a hidden `_stix.json`.  A `reviewed_only` export gets its own
 * `_stix_reviewed_only.json` suffix, so the two exports never overwrite each
 * other in the downloads folder (ADR-0111).
 */
export function bundleFilename(originalFilename?: string | null, mode?: ExportMode): string {
  const base = (originalFilename ?? '').trim().replace(/\.[^.]+$/, '').trim()
  const suffix = mode === 'reviewed_only' ? '_stix_reviewed_only' : '_stix'
  return `${base || 'bundle'}${suffix}.json`
}

/**
 * Fetch a job's finalized STIX 2.1 bundle and trigger a browser download as a
 * pretty-printed JSON file named `<report>_stix.json` (`<report>_stix_reviewed_only.json`
 * in `reviewed_only` mode, ADR-0111).
 *
 * Shared by the Review and Graph pages so the download behaviour stays in one
 * place. Throws if the bundle isn't available yet, or a `BundleRefusedError` when
 * the STIX schemas refused it; callers handle the error (e.g. surface an alert).
 * `mode` asks the server for the other export (`?mode=…`), built on demand.
 *
 * Returns the verdict the served file carries (`X-Bundle-Validation`), so a
 * caller can tell the user what was downloaded even after the fact (#930).
 *
 * @param jobId            The job whose bundle to download.
 * @param originalFilename The job's source filename; its extension is stripped
 *                         and `_stix.json` appended. Falls back to "bundle".
 * @param mode             The export mode: "all" (default) or "reviewed_only".
 */
export async function downloadBundle(
  jobId: string,
  originalFilename?: string | null,
  mode?: ExportMode,
): Promise<string> {
  const { bundle, validation } = await fetchBundleWithVerdict(jobId, mode)
  const blob   = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
  const url    = URL.createObjectURL(blob)
  const a      = document.createElement('a')
  a.href     = url
  a.download = bundleFilename(originalFilename, mode)
  try {
    document.body.appendChild(a); a.click()
  } finally {
    // Revoked whatever the click did (#1098.3); deferred — revoking synchronously
    // after click() breaks Firefox.
    a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 100)
  }
  return validation
}
