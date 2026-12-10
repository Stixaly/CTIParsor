// The "Installation" page (route /install, ADR-0112, issue #939): reads
// GET /api/llm/diagnostic and says what runs, what is skipped and why — the
// provider, whether its model answers, whether the image probe passes, whether
// the default marking may leave the machine — then the qualified configuration
// of ADR-0100 to copy, and the link to docs/configuration.md.  The route never
// returns a secret, so the page shows it as it is.

import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Activity, AlertTriangle, CheckCircle2, Loader2, XCircle } from 'lucide-react'
import { fetchLlmDiagnostic, errorDetail } from '../api/client'
import type { LlmDiagnostic } from '../types'

const SERIF = "'Source Serif 4', Georgia, serif"
const MONO = "'JetBrains Mono', ui-monospace, monospace"

// The qualified configuration of ADR-0100 — the one documented place is
// docs/configuration.md#qualified-for-10; this block is the copy of it.
const QUALIFIED_ENV = `LLM_PROVIDER=vllm
VLLM_BASE_URL=http://<server>:8000
VLLM_MODEL=Inferact/Qwen3.8-27B-NVFP4
VLLM_ENABLE_THINKING=false
LLM_TIMEOUT=600
LLM_TEMPERATURE=0
LLM_SEED=13
VISION_PROVIDER=vllm
WORKER_JOB_TIMEOUT=3600`

const CONFIG_DOC_URL = 'https://github.com/Stixaly/CTIParsor/blob/main/docs/configuration.md#qualified-for-10'

function Row({ label, children, tone }: { label: string; children: React.ReactNode; tone?: string }) {
  return (
    <div style={{ display: 'flex', gap: 12, padding: '7px 0', borderBottom: '1px solid var(--rule-soft)', fontSize: 13, alignItems: 'baseline' }}>
      <span style={{ width: 190, flexShrink: 0, fontSize: 11.5, fontWeight: 600, letterSpacing: '.04em', textTransform: 'uppercase', color: 'var(--ink-3)' }}>
        {label}
      </span>
      <span style={{ flex: 1, color: tone ?? 'var(--ink-2)' }}>{children}</span>
    </div>
  )
}

const ok = (text: string) => (
  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--ok)' }}>
    <CheckCircle2 size={13} /> {text}
  </span>
)
const bad = (text: string) => (
  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--no)' }}>
    <XCircle size={13} /> {text}
  </span>
)
const unknown = (text: string) => (
  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--ink-3)' }}>
    <AlertTriangle size={13} /> {text}
  </span>
)

function Stage3Block({ d }: { d: LlmDiagnostic }) {
  const s = d.stage3
  return (
    <section style={{ background: 'var(--bg-elev)', border: '1px solid var(--rule)', borderRadius: 12, padding: '14px 18px' }}>
      <h2 style={{ margin: '0 0 6px', fontFamily: SERIF, fontSize: 17, fontWeight: 700, color: 'var(--ink)' }}>
        LLM enrichment (Stage 3)
      </h2>
      <Row label="Provider">
        <code style={{ fontFamily: MONO, fontSize: 12 }}>{d.provider}</code>
        {' / '}
        <code style={{ fontFamily: MONO, fontSize: 12 }}>{d.model}</code>
        {' — '}
        {d.provider_configured ? ok('configured') : bad('not configured')}
        {d.missing.length > 0 && (
          <span style={{ color: 'var(--ink-3)' }}> — missing: {d.missing.join(', ')}</span>
        )}
      </Row>
      <Row label="Model probe">
        {!d.model_probe.probed
          ? unknown(`not probed — ${d.model_probe.detail}`)
          : d.model_probe.reachable
            ? ok('the server lists this model')
            : bad(`unreachable — ${d.model_probe.detail}`)}
      </Row>
      <Row label="Would run">
        {s.would_run ? ok('yes') : bad('no')}
        {s.reasons.length > 0 && (
          <ul style={{ margin: '4px 0 0', paddingLeft: 18, color: 'var(--ink-3)' }}>
            {s.reasons.map(r => <li key={r}>{r}</li>)}
          </ul>
        )}
      </Row>
    </section>
  )
}

function VisionBlock({ d }: { d: LlmDiagnostic }) {
  const v = d.vision
  return (
    <section style={{ background: 'var(--bg-elev)', border: '1px solid var(--rule)', borderRadius: 12, padding: '14px 18px' }}>
      <h2 style={{ margin: '0 0 6px', fontFamily: SERIF, fontSize: 17, fontWeight: 700, color: 'var(--ink)' }}>
        Figure reading (Stage 1f)
      </h2>
      <Row label="Provider">
        {v.provider === null
          ? <span>none named — no figure is sent</span>
          : <><code style={{ fontFamily: MONO, fontSize: 12 }}>{v.provider}</code>{v.model ? ` / ${v.model}` : ''}</>}
      </Row>
      <Row label="Image probe">
        {v.waived
          ? unknown('waived by VISION_ASSUME_CAPABLE')
          : v.image_probe === null
            ? unknown(`not run — ${v.reason}`)
            : v.image_probe
              ? ok('passed')
              : bad(`did not pass — ${v.reason}`)}
      </Row>
    </section>
  )
}

function EgressBlock({ d }: { d: LlmDiagnostic }) {
  const e = d.egress
  const verdict = (allowed: boolean, reason: string) =>
    allowed ? ok('allowed') : bad(`refused — ${reason}`)
  return (
    <section style={{ background: 'var(--bg-elev)', border: '1px solid var(--rule)', borderRadius: 12, padding: '14px 18px' }}>
      <h2 style={{ margin: '0 0 6px', fontFamily: SERIF, fontSize: 17, fontWeight: 700, color: 'var(--ink)' }}>
        Network egress for the default marking (TLP:{e.tlp})
      </h2>
      <Row label="Report text (Stage 3)">
        {verdict(e.text.allowed, e.text.reason)}
        <span style={{ color: 'var(--ink-3)' }}> — {e.text.provider}{e.text.host ? ` (${e.text.host})` : ''}{e.text.local ? ', local' : ', external'}</span>
      </Row>
      <Row label="Figures (Stage 1f)">
        {e.figures === null
          ? <span>no vision backend named — nothing is sent</span>
          : <>{verdict(e.figures.allowed, e.figures.reason)}
            <span style={{ color: 'var(--ink-3)' }}> — {e.figures.provider}{e.figures.host ? ` (${e.figures.host})` : ''}</span></>}
      </Row>
    </section>
  )
}

export default function InstallStatus() {
  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['llmDiagnostic'],
    queryFn: fetchLlmDiagnostic,
    refetchInterval: 30_000,
    retry: false,
  })

  return (
    <div style={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
      {/* ── Top bar ── */}
      <div style={{
        borderBottom: '1px solid var(--rule)', padding: '11px 26px',
        display: 'flex', alignItems: 'center', justifyContent: 'space-between',
        background: 'var(--bg-elev)', flexShrink: 0,
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span style={{ fontSize: 14, fontWeight: 700, color: 'var(--ink)' }}>Installation</span>
          <span style={{ fontSize: 13, color: 'var(--ink-4)' }}>/</span>
          <span style={{ fontSize: 14, fontWeight: 500, color: 'var(--ink-2)' }}>Status</span>
        </div>
        <button className="btn-ghost" style={{ fontSize: 11.5 }} onClick={() => refetch()} disabled={isFetching}>
          {isFetching ? 'Refreshing…' : 'Refresh'}
        </button>
      </div>

      {/* ── Body ── */}
      <div style={{ flex: 1, overflowY: 'auto', padding: '26px 30px 60px', display: 'flex', flexDirection: 'column', gap: 18, maxWidth: 900 }}>
        <div>
          <h1 style={{ margin: '0 0 5px', fontFamily: SERIF, fontSize: 26, fontWeight: 700, letterSpacing: '-0.015em', lineHeight: 1.1, color: 'var(--ink)' }}>
            Installation status
          </h1>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--ink-3)' }}>
            What runs on this installation, what is skipped and why — read live from{' '}
            <code style={{ fontFamily: MONO, fontSize: 12 }}>GET /api/llm/diagnostic</code>. The route answers no
            secret: no API key, no base URL.
          </p>
        </div>

        {isLoading ? (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--ink-4)', padding: '24px 0' }}>
            <Loader2 size={18} className="animate-spin" /> Loading…
          </div>
        ) : isError ? (
          <div role="alert" style={{ padding: '12px 14px', borderRadius: 10, fontSize: 13, color: 'var(--ink-2)', background: 'color-mix(in oklab, var(--no) 8%, var(--bg-elev))', border: '1px solid color-mix(in oklab, var(--no) 30%, var(--rule))' }}>
            The diagnostic could not be read ({errorDetail(error)}).
          </div>
        ) : data ? (
          <>
            <Stage3Block d={data} />
            <VisionBlock d={data} />
            <EgressBlock d={data} />

            {/* ── the qualified configuration, to copy (ADR-0100) ── */}
            <section style={{ background: 'var(--bg-elev)', border: '1px solid var(--rule)', borderRadius: 12, padding: '14px 18px' }}>
              <h2 style={{ margin: '0 0 6px', fontFamily: SERIF, fontSize: 17, fontWeight: 700, color: 'var(--ink)' }}>
                Qualified configuration (ADR-0100)
              </h2>
              <p style={{ margin: '0 0 8px', fontSize: 12.5, color: 'var(--ink-3)' }}>
                The LLM configuration qualified for 1.0 is a local vLLM serving{' '}
                <code style={{ fontFamily: MONO, fontSize: 12 }}>Inferact/Qwen3.8-27B-NVFP4</code>, for the text and the
                figures. Copy these variables into <code style={{ fontFamily: MONO, fontSize: 12 }}>.env</code> —{' '}
                <code style={{ fontFamily: MONO, fontSize: 12 }}>VLLM_BASE_URL</code> is your server's address. The one
                documented place is{' '}
                <a href={CONFIG_DOC_URL} target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>
                  docs/configuration.md#qualified-for-10
                </a>
                {' '} ({data.configuration_doc} in the repository).
              </p>
              <pre style={{
                margin: 0, padding: 12, borderRadius: 8, fontFamily: MONO, fontSize: 12, lineHeight: 1.6,
                background: 'var(--bg)', color: 'var(--ink-2)', border: '1px solid var(--rule-soft)',
                overflowX: 'auto',
              }}>{QUALIFIED_ENV}</pre>
            </section>
          </>
        ) : null}

        <p style={{ fontSize: 11.5, color: 'var(--ink-4)' }}>
          <Activity size={12} style={{ verticalAlign: '-2px', marginRight: 4 }} />
          A report's own run configuration (the allow-listed environment and models it ran with, ADR-0094 item 13)
          is on its review page, under “Run configuration”.{' '}
          <Link to="/dashboard" style={{ color: 'var(--accent)' }}>Back to the dashboard</Link>
        </p>
      </div>
    </div>
  )
}
