- **The review UI never offers a stale bundle for download again (#1360).** On opening `/review/{id}`, the bundle's
  freshness is now confirmed with `GET /bundle/status` (`bundle_stale`, not just revision equality) before the
  "Bundle current" banner, Download, Export to OpenCTI or "Reviewed only" appear; while unconfirmed the page shows
  "Checking bundle…", on error "Bundle status unknown", and neither the click nor the `F` key downloads. The same
  fail-closed check now guards the Dashboard and Graph download buttons, and the OpenCTI export dialog (secrev).
