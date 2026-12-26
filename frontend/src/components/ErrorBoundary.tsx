// Last-resort error boundary (#1670): a render error in one page shows a short
// message instead of an empty window. The technical detail goes to the console only.

import { Component, type ErrorInfo, type ReactNode } from 'react'

interface Props {
  children: ReactNode
}

interface State {
  failed: boolean
}

export default class ErrorBoundary extends Component<Props, State> {
  state: State = { failed: false }

  static getDerivedStateFromError(): State {
    return { failed: true }
  }

  componentDidCatch(error: unknown, info: ErrorInfo) {
    console.error('Render error', error, info.componentStack)
  }

  render() {
    if (!this.state.failed) return this.props.children
    return (
      <div role="alert" style={{ padding: 24, color: 'var(--ink-2)' }}>
        <h1 style={{ fontSize: 20, marginBottom: 8 }}>Something went wrong</h1>
        <p style={{ marginBottom: 16 }}>The page could not be shown. Reload it, or go back to the dashboard.</p>
        <div style={{ display: 'flex', gap: 12 }}>
          <button type="button" className="btn-primary" onClick={() => window.location.reload()}>
            Reload the page
          </button>
          <a href="/dashboard" className="btn-ghost">Go to the dashboard</a>
        </div>
      </div>
    )
  }
}
