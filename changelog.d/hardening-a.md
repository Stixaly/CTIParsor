- **Air-gap installs now need a proof of where the bundle comes from.**
  `setup.sh --offline`, `check_offline_bundle_docker.sh` and
  `update_offline_corpora.sh` load nothing without
  `OFFLINE_BUNDLE_DIGEST=<sha256 of SHA256SUMS>` (printed by the packaging
  script), `OFFLINE_ALLOWED_SIGNERS=<file>` (bundles signed with
  `OFFLINE_SIGNING_KEY`) or `OFFLINE_ALLOW_UNVERIFIED=1`. A file that
  `SHA256SUMS` does not list is refused, and `bundle.env` is read as data.
  Unpack the bundle in an empty directory outside the source tree.
- **The `proxy` profile limits the request rate.** Each client address gets 10
  requests a second, with bursts of 1000, then `429`. Use a long generated
  password all the same.
- **Deployment files are stricter.** Nested `.env` files and `.secrets`
  directories stay out of the image build context (rebuild images you built
  from a checkout that held such files, and renew what they contained); the
  capture proxy blocks every destination range the application calls not
  public; `CTI_DB_PASSWORD` is blank in the environment of the containers that
  read `.env`; the CI service images are pinned by digest.
- **Documented: what stays readable inside a deployment.** LLM API keys show in
  `docker inspect`, and with the `monitoring` profile any container on the app's
  networks can read Prometheus.
- **Site-local IPv6 addresses are internal.** `fec0::/10` is refused as a destination of a page capture or of a push.
