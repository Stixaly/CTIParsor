import { describe, it, expect, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import EntityPopover from './EntityPopover'

// The create popover picks a type for the selected text.  An IoC whose format
// does not match asks first ("Format does not match"); a defanged IoC is refanged
// before it is checked, so the analyst's copy of a report needs no edit (#554).

function renderPopover(text: string, onClose = vi.fn(), onCreate = vi.fn()) {
  render(
    <EntityPopover
      state={{ mode: 'create', x: 100, y: 100, text }}
      onClose={onClose}
      onCreate={onCreate}
    />,
  )
  return { onClose, onCreate }
}

describe('EntityPopover — defanged IoCs (#554)', () => {
  it.each([
    [' evil[.]com ', 'Domain', 'evil.com'],
    ['192.168.1[.]1', 'IPv4', '192.168.1.1'],
    ['hxxps://evil.example/gate.php', 'URL', 'https://evil.example/gate.php'],
    ['user[@]host.com', 'Email', 'user@host.com'],
    ['hxxp[://]evil[.]com', 'URL', 'http://evil.com'],
    ['h[tt]ps(:)//evil[dot]com', 'URL', 'https://evil.com'],
    ['evil[.com', 'Domain', 'evil.com'],
    ['evil [.] com', 'Domain', 'evil.com'],
    ['user{at}host(dot)com', 'Email', 'user@host.com'],
  ])('takes %s as %s without the format warning, and stores %s (#1605)', async (text, label, stored) => {
    const user = userEvent.setup()
    const { onCreate } = renderPopover(text)

    await user.click(screen.getByRole('button', { name: new RegExp(`^${label}`) }))

    expect(screen.queryByText('Format does not match')).not.toBeInTheDocument()
    expect(onCreate).toHaveBeenCalledWith(stored, expect.any(String))
  })

  it('keeps the characters of a name', async () => {
    const user = userEvent.setup()
    const { onCreate } = renderPopover('Gang(at)Work')
    await user.click(screen.getByRole('button', { name: /^Malware/ }))
    expect(onCreate).toHaveBeenCalledWith('Gang(at)Work', 'malware')
  })

  it('still warns about a defanged IoC whose refanged form does not match', async () => {
    const user = userEvent.setup()
    const { onCreate } = renderPopover('evil[.]com')

    await user.click(screen.getByRole('button', { name: /^IPv4/ }))

    expect(await screen.findByText('Format does not match')).toBeInTheDocument()
    expect(onCreate).not.toHaveBeenCalled()
  })
})

describe('EntityPopover — an IPv6 range (#1385)', () => {
  it.each([
    ['2001:db8:42::/48', true], ['::/0', true], ['2001:db8::1/128', true], ['2001:db8::1', true],
    ['2001:db8::/129', false], ['2001:db8::/', false],
  ])('%s as IPv6: accepted without a warning is %s', async (text, accepted) => {
    const user = userEvent.setup()
    const { onCreate } = renderPopover(text)
    await user.click(screen.getByRole('button', { name: /^IPv6/ }))
    expect(screen.queryByText('Format does not match') === null).toBe(accepted)
    expect(onCreate).toHaveBeenCalledTimes(accepted ? 1 : 0)
  })
})

describe('EntityPopover — Escape while the format warning is shown (#559)', () => {
  it('closes the popover when Escape is pressed on the warning', async () => {
    const user = userEvent.setup()
    const { onClose, onCreate } = renderPopover('evil.com')

    await user.click(screen.getByRole('button', { name: /^IPv4/ }))
    expect(await screen.findByText('Format does not match')).toBeInTheDocument()

    fireEvent.keyDown(document.body, { key: 'Escape' })

    expect(onClose).toHaveBeenCalledTimes(1)
    expect(onCreate).not.toHaveBeenCalled()
  })
})

describe('EntityPopover — Escape already taken by a menu or dialog above', () => {
  it('does not close on an Escape whose default was already prevented', () => {
    const { onClose } = renderPopover('APT29')
    const event = new KeyboardEvent('keydown', { key: 'Escape', cancelable: true })
    event.preventDefault()
    window.dispatchEvent(event)
    expect(onClose).not.toHaveBeenCalled()
  })

  it('closes once on an Escape nothing else took', () => {
    const { onClose } = renderPopover('APT29')
    fireEvent.keyDown(document.body, { key: 'Escape' })
    expect(onClose).toHaveBeenCalledTimes(1)
  })
})

describe('EntityPopover — Escape after « ← Back » on the format warning (#824)', () => {
  // A domain picked as an IPv4: the warning shows, « ← Back » hides it and brings the search input back.
  it('closes once on Escape after going back, with the focus on nothing', async () => {
    const user = userEvent.setup()
    const { onClose } = renderPopover('evil.com')

    await user.click(screen.getByRole('button', { name: /^IPv4/ }))
    expect(await screen.findByText('Format does not match')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: '← Back' }))

    fireEvent.keyDown(document.body, { key: 'Escape' })
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it('closes once on Escape in the search input', async () => {
    const { onClose } = renderPopover('evil.com')
    fireEvent.keyDown(screen.getByPlaceholderText('Filter types…'), { key: 'Escape' })
    expect(onClose).toHaveBeenCalledTimes(1)
  })
})
