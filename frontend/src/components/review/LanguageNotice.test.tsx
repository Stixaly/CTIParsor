import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { StageRecord } from '../../types'
import LanguageNotice from './LanguageNotice'

const stage = (language?: StageRecord['language']): StageRecord[] => [{ stage: '1', status: 'ran', language }]

describe('LanguageNotice (#685)', () => {
  it('shows the warnings of a report that is not in English', () => {
    render(<LanguageNotice stages={stage({ language: 'fr', warnings: ['Detected language fr is outside the scope.'] })} />)
    expect(screen.getByRole('region', { name: 'Language of the report' }))
      .toHaveTextContent('Detected language fr is outside the scope.')
  })

  it.each([[undefined], [stage()], [stage(null)], [stage({ language: 'en', warnings: [] })]])(
    'shows nothing for an English report, or one analysed before', stages => {
      const { container } = render(<LanguageNotice stages={stages} />)
      expect(container).toBeEmptyDOMElement()
    })
})
