- **The monitoring profile builds Prometheus and keeps only Grafana's signed Prometheus data source (#1465).**
  Enable `monitoring` in `COMPOSE_PROFILES` and run `bash scripts/rebuild_service_images.sh`
  before `docker compose up -d`. Allow time to compile Prometheus with an updated Go
  toolchain. See `docs/operations.md` to restore the full Grafana image for other
  data sources. Regenerate offline bundles on a connected host.
- **The API and worker reject conflicting HTTP Content-Length values (#1465).**
  Both images include the CPython 3.14.11 backport for CVE-2026-147483. The Squid
  image and the Redis image on the OpenCTI test bench also have updated digests.
- **The local Ollama image updates glibc (#1465).** Rebuild the `ollama` profile
  to use `localhost/ctiparsor-ollama:0.40.25-r2`.
