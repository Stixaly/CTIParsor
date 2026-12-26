// Catch-all page (#1665): an unknown URL says so and links back, instead of an
// empty window with no sidebar and no way out.

import { Link } from 'react-router-dom'

export default function NotFound() {
  return (
    <div role="alert" style={{ padding: 24, color: 'var(--ink-2)' }}>
      <h1 style={{ fontSize: 20, marginBottom: 8 }}>Page not found</h1>
      <p style={{ marginBottom: 16 }}>The address you followed does not match any page of CTIParsor.</p>
      <Link to="/dashboard" className="btn-primary">Go to the dashboard</Link>
    </div>
  )
}
