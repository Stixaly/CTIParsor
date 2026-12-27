import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import SourceInfo from './SourceInfo'
import { ReadOnlyContext } from './readOnly'
import { fetchSourceInfo, setSourceInfo } from '../../api/client'

vi.mock('../../api/client', () => ({ fetchSourceInfo: vi.fn(), setSourceInfo: vi.fn() }))

const fetchMock = vi.mocked(fetchSourceInfo)
const setMock = vi.mocked(setSourceInfo)

const EMPTY = { publisher: null, url: null, reliability: null, origin: null }
const STORED = { publisher: 'ACME Intel', url: 'https://example.org/r', reliability: 'B' as const, origin: 'page' as const }

function renderPanel(readOnly = false, onSaved = vi.fn()) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={client}>
      <ReadOnlyContext.Provider value={readOnly}>
        <SourceInfo jobId="job-a" onSaved={onSaved} />
      </ReadOnlyContext.Provider>
    </QueryClientProvider>,
  )
  return onSaved
}

beforeEach(() => {
  fetchMock.mockReset()
  setMock.mockReset()
})

describe('SourceInfo (#978)', () => {
  it('says the source is not set until the server states one', async () => {
    fetchMock.mockResolvedValue(EMPTY)
    renderPanel()
    expect(await screen.findByText(/not set, reliability not set/)).toBeInTheDocument()
    expect(screen.getByLabelText('Publisher')).toHaveValue('')
    expect(screen.getByLabelText('Reliability')).toHaveValue('')
  })

  it('shows the publisher and the reliability, and the address is not a link', async () => {
    fetchMock.mockResolvedValue(STORED)
    renderPanel()
    expect(await screen.findByText(/ACME Intel, reliability B/)).toBeInTheDocument()
    expect(screen.getByLabelText('Address')).toHaveValue('https://example.org/r')
    expect(screen.queryByRole('link')).toBeNull()
  })

  it('sends the three values, empty ones as null, and reports the save', async () => {
    fetchMock.mockResolvedValue(EMPTY)
    setMock.mockResolvedValue({ ...STORED, publisher: 'Other', url: null, origin: 'analyst' })
    const onSaved = renderPanel()
    await screen.findByText(/not set, reliability not set/)
    fireEvent.change(screen.getByLabelText('Publisher'), { target: { value: '  Other  ' } })
    fireEvent.change(screen.getByLabelText('Reliability'), { target: { value: 'C' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(onSaved).toHaveBeenCalled())
    expect(setMock).toHaveBeenCalledWith('job-a', { publisher: 'Other', url: null, reliability: 'C' })
  })

  it('shows the reason the server refused the value', async () => {
    fetchMock.mockResolvedValue(EMPTY)
    setMock.mockRejectedValue(new Error('409: {"detail":"Cannot change the source of a job that is \'processing\'"}'))
    const onSaved = renderPanel()
    await screen.findByText(/not set, reliability not set/)
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent("Cannot change the source of a job that is 'processing'")
    expect(onSaved).not.toHaveBeenCalled()
  })

  it('is read-only for a reader: no Save button, no field to edit', async () => {
    fetchMock.mockResolvedValue(STORED)
    renderPanel(true)
    await screen.findByText(/ACME Intel/)
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull()
    expect(screen.getByLabelText('Publisher')).toHaveAttribute('readonly')
    expect(screen.getByLabelText('Reliability')).toBeDisabled()
  })
})
