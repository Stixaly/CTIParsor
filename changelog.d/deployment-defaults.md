- **The Docker stack publishes and shares less by default.** The HTTPS proxy is
  published on `127.0.0.1` until `CTI_TLS_BIND` names another address: an install that
  enabled the proxy by hand and is used from other machines must add
  `CTI_TLS_BIND=0.0.0.0` to `.env` (`setup.sh --https` already writes it). Ollama runs
  as uid 1001 instead of root, and keeps its existing model volume. Prometheus answers
  to Grafana only, at `http://prometheus:9090`.
- **Provider keys can be given as files.** A file named after its variable in
  `.secrets/env/` replaces the value of `.env`, which `docker inspect` shows. An
  existing `.env` keeps working ("Keys in files" in `docs/docker.md`).
- **The default NLP models are pinned.** The bootstrap downloads them at a fixed
  revision and checks the SHA-256 of each file (`requirements/nlp-models.toml`).
