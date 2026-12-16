import { useEffect, useRef } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from 'react-router-dom'
import { fetchRelatedReports, ReportNotFoundError, type RelatedReports } from '../api/client'

const exclusions: [keyof RelatedReports['excluded'], string][] = [
  ['benign', 'Benign values'],
  ['common', 'Common values'],
  ['oversized', 'Oversized values'],
  ['blank', 'Blank values'],
  ['probe_limited', 'Values skipped at the lookup limit'],
  ['reruns', 'Reports from the same rerun family'],
  ['identical_imports', 'Identical imports'],
]

function RelatedResults({ data }: { data: RelatedReports }) {
  return (
    <>
      {data.truncated && <p>More related reports share evidence than are shown here.</p>}
      {data.source_limited && <p>The source comparison limit was reached; some values were skipped.</p>}
      {data.excluded.probe_limited > 0 && <p>The lookup limit was reached for some values.</p>}
      <p>Compared values: {data.compared_values}</p>
      <ul aria-label="Excluded from the comparison">
        {exclusions.map(([key, label]) => <li key={key}>{label}: {data.excluded[key]}</li>)}
      </ul>
      {data.reports.length > 0 && (
        <ol aria-label="Related reports">
          {data.reports.map(report => (
            <li key={report.job_id}>
              <article>
                <h2><Link to={`/review/${encodeURIComponent(report.job_id)}`}>{report.filename}</Link></h2>
                <p>Shares {report.counts.strong} strong, {report.counts.medium} medium, and {report.counts.weak} weak values.</p>
                <ul aria-label="Shared values">
                  {report.evidence.map((item, index) => (
                    // The position makes the key unique even when two rows show the same type and value.
                    <li key={`${index}:${item.entity_type}:${item.value}`}>
                      {item.strength} · {item.entity_type} · <code>{item.value}</code>
                    </li>
                  ))}
                </ul>
                {report.counts.strong + report.counts.medium + report.counts.weak > report.evidence.length &&
                  <p>Showing the {report.evidence.length} most discriminating shared values.</p>}
              </article>
            </li>
          ))}
        </ol>
      )}
    </>
  )
}

function comparisonStatus(data: RelatedReports | null | undefined) {
  if (data === undefined) return 'Loading related reports…'
  if (data === null) return 'This report has not been analysed yet.'
  if (data.state === 'nothing_to_compare') return 'This report has no usable values to compare.'
  if (data.state === 'no_matches') return 'No related reports found.'
  const count = data.reports.length
  return `Showing ${count} related ${count === 1 ? 'report' : 'reports'}.`
}

export default function Related() {
  const { jobId = '' } = useParams()
  const heading = useRef<HTMLHeadingElement>(null)
  const result = useQuery({
    queryKey: ['related', jobId],
    queryFn: ({ signal }) => fetchRelatedReports(jobId, signal),
    // Each opening asks the server again: a decision made in the review page changes the answer.
    staleTime: 0,
    retry: false,
  })

  useEffect(() => { heading.current?.focus() }, [jobId])

  return (
    <main aria-labelledby="related-title" style={{ maxWidth: 860, margin: '0 auto', padding: '24px 20px', overflowWrap: 'anywhere' }}>
      <h1 id="related-title" ref={heading} tabIndex={-1}>Related reports</h1>
      <Link to={`/review/${encodeURIComponent(jobId)}`}>Back to report review</Link>
      <p>This view shows which reports share values. Shared values do not establish attribution.</p>
      <p role="status">{result.isError ? '' : comparisonStatus(result.data)}</p>
      {result.error instanceof ReportNotFoundError ? (
        <p role="alert">This report does not exist.</p>
      ) : result.isError ? (
        <>
          <p role="alert">Could not compute related reports.</p>
          <button type="button" onClick={() => { void result.refetch() }} disabled={result.isFetching}>Retry</button>
        </>
      ) : result.data && <RelatedResults data={result.data} />}
    </main>
  )
}
