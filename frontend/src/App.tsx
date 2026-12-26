// Route table. The pages with the sidebar (Dashboard, Policy, Settings, Access,
// Account) sit in Layout. Review, Graph and Coverage are full-window and outside it.
// Role gates are the RequireRole and RequireSession wrappers (RequireAuth.tsx);
// /login is open. The review and graph routes are keyed by job id (ReviewForJob,
// GraphForJob), so a new job starts from a fresh page.

import { Routes, Route, Navigate, useParams } from 'react-router-dom'
import { ThemeProvider } from './context/ThemeContext'
import Layout from './components/Layout'
import Dashboard from './pages/Dashboard'
import Search from './pages/Search'
import InstallStatus from './pages/InstallStatus'
import Review from './pages/Review'
import Related from './pages/Related'
import Graph from './pages/Graph'
import Coverage from './pages/Coverage'
import Policy from './pages/Policy'
import Settings from './pages/Settings'
import Login from './pages/Login'
import Access from './pages/Access'
import Account from './pages/Account'
import NotFound from './pages/NotFound'
import { AuthProvider } from './context/AuthContext'
import { RequireAuth, RequireRole, RequireSession } from './components/RequireAuth'

// Keyed by job: another job remounts the review, so nothing from the last one
// (bootstrap refs, "review completed", "bundle outdated") carries over (#450).
// Preferences live in localStorage and survive the remount.
function ReviewForJob() {
  const { jobId } = useParams<{ jobId: string }>()
  return <Review key={jobId} />
}

// Keyed by job too: the drill-in of one report must not carry over to the next (#879).
function CoverageForJob() {
  const { jobId } = useParams<{ jobId: string }>()
  return <Coverage key={jobId} />
}

// Keyed by job as well: /graph/A → /graph/B remounts the graph, so no state of
// the previous job (selection, filters, pending edits) carries over (#1275).
function GraphForJob() {
  const { jobId } = useParams<{ jobId: string }>()
  return <Graph key={jobId} />
}

export default function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <Routes>
          {/* ── Sign-in — outside the layout, and open ── */}
          <Route path="/login" element={<Login />} />

          <Route element={<RequireAuth />}>
            {/* ── Sidebar layout — Dashboard + Policy ── */}
            <Route element={<Layout />}>
              <Route path="/" element={<Navigate to="/dashboard" replace />} />
              <Route path="/dashboard" element={<Dashboard />} />
              <Route path="/search" element={<Search />} />
              <Route path="/install" element={<InstallStatus />} />
              <Route element={<RequireRole role="admin" />}>
                <Route path="/policy"    element={<Policy />} />
                <Route path="/settings"  element={<Settings />} />
              </Route>
              <Route element={<RequireSession />}>
                <Route path="/account"   element={<Account />} />
                <Route element={<RequireRole role="admin" />}>
                  <Route path="/access"  element={<Access />} />
                </Route>
              </Route>
            </Route>

            {/* ── Full-screen — Review + Graph (no sidebar) ── */}
            <Route path="/review/:jobId" element={<ReviewForJob />} />
            <Route path="/related/:jobId" element={<Related />} />
            <Route path="/graph/:jobId"  element={<GraphForJob />} />
            <Route path="/coverage/:jobId" element={<CoverageForJob />} />

            {/* ── Any other address: say so, with a way back (#1665) ── */}
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
      </AuthProvider>
    </ThemeProvider>
  )
}
