import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { StageRecord } from '../../types'
import PartialReads from './PartialReads'

const RAN: StageRecord = { stage: '2', label: 'regex IoCs', status: 'ran', reason: '' }

const SPACY_CUT: StageRecord = {
  stage: '2', label: 'regex IoCs', status: 'ran', reason: '',
  partial_reads: [{
    bound: 'spacy_max_chars', label: 'spaCy NER', unit: 'characters',
    read: 100000, total: 412300, limit: 100000, env: 'SPACY_MAX_TEXT_CHARS',
    message: 'spaCy NER read 100,000 of 412,300 characters (SPACY_MAX_TEXT_CHARS=100000)',
  }],
}

const DOC_CUT: StageRecord = {
  stage: '3doc', label: 'document-level relations', status: 'ran', reason: '',
  partial_reads: [{
    bound: 'llm_doc_max_prompt_length', label: 'document-level relations (3doc)', unit: 'characters',
    read: 299800, total: 412300, limit: 300000, env: 'LLM_DOC_MAX_PROMPT_LENGTH',
    message: 'document-level relations (3doc) read 299,800 of 412,300 characters (LLM_DOC_MAX_PROMPT_LENGTH=300000)',
  }],
}

describe('PartialReads', () => {
  it('shows each cut as a readable warning, naming the stage', () => {
    render(<PartialReads stages={[RAN, SPACY_CUT, DOC_CUT]} />)
    const panel = screen.getByRole('region', { name: 'Stages that read the document in part' })
    expect(panel).toHaveTextContent('Stage 2 — regex IoCs: spaCy NER read 100,000 of 412,300 characters (SPACY_MAX_TEXT_CHARS=100000)')
    expect(panel).toHaveTextContent('Stage 3doc — document-level relations: document-level relations (3doc) read 299,800 of 412,300 characters (LLM_DOC_MAX_PROMPT_LENGTH=300000)')
    // a warning, not an error: no alert role
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('shows nothing when no stage carries a partial read, or when there is no report', () => {
    const { container, rerender } = render(<PartialReads stages={[RAN]} />)
    expect(container).toBeEmptyDOMElement()
    rerender(<PartialReads stages={[{ ...RAN, partial_reads: [] }]} />)
    expect(container).toBeEmptyDOMElement()
    rerender(<PartialReads stages={undefined} />)
    expect(container).toBeEmptyDOMElement()
  })
})
