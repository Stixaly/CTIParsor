- **PostgreSQL, nginx and Ollama get package fixes at build time (#1465).**
  On a connected host, run `bash scripts/rebuild_service_images.sh` with your
  usual `COMPOSE_PROFILES`, then `docker compose up -d`. A pull alone leaves
  the local images unchanged. For offline installs, regenerate the bundle
  on a connected host and transfer it with the matching source tree.
- **GitHub Code scanning can filter Grype alerts by scope (#1465).** Use
  `tag:ctiparsor-production` for the API, worker and production services or
  `tag:ctiparsor-test` for development images and test benches.
