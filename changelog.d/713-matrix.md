- **An OpenCTI export checks the marking written in the bundle (#713).** Only the marking of the report was
  read. A report without one, finalized as AMBER and exported after `STIX_TLP` became GREEN, was accepted by
  a destination limited to GREEN. The export now takes the more restrictive of the two, as the TAXII push does,
  and refuses a bundle whose marking is unknown.
- **`scripts/probe_vlm_figures.py` follows the TLP rule (#713).** It sent pages of a report to a hosted model
  whatever the marking. It now takes `--tlp`, refuses when the marking (AMBER by default) forbids the provider,
  and follows no redirect.
- **A cached embedding model is loaded without a request to Hugging Face (#713).** Stage 2c contacted the hub at
  each load. A model that is not in the cache is still downloaded.
- **Grafana no longer contacts grafana.com on its own (#713).** It checked for updates, loaded a news feed, and
  downloaded plugins the dashboard does not use at each start. `compose.yaml` turns the three off.
- **Each outbound network flow is described (#713),** in `docs/network-egress.md`: who starts it, what is sent
  and to whom, the TLP rule, and what a refusal or an outage does.
