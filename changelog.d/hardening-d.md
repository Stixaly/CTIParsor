- **A new password or a change of role now ends what was granted before.** `set-password` (and the
  administrator's password form) revokes the account's API tokens, and a change of role, by an
  administrator or from the identity provider's groups, ends its sessions and revokes its tokens; so does
  removing every mapped group.
- **An OIDC account must have signed in recently.** Its sessions and API tokens are refused more than
  `OIDC_ROLE_MAX_AGE_HOURS` (default 24) after the last sign-in: a script using such a token stops
  until the owner signs in again.
- **Bundle rebuilds are bounded.** A worker runs `REBUILD_MAX_CONCURRENT` of them at a time (default 1), and
  the API as many `sync=1` ones: beyond, 429 with `Retry-After`.
- **TAXII: `TAXII_TLS_VERIFY=false` alone is refused.** Pin the certificate with `TAXII_CERT_SHA256`,
  or set `TAXII_ALLOW_INSECURE_TLS=1`.
- **Credentials are kept out of logs, answers and progress events.** Provider errors, git errors and
  corpus addresses are redacted, and an unreadable model answer is no longer quoted in the log. The
  `done` event of a failed run gives the error type; the detail is in the server log.
- **A name in `LLM_LOCAL_HOSTS` must resolve to private or loopback addresses.** One that does not
  resolve, or resolves elsewhere (a global IPv6 address included), is treated as external: put the
  server's private IP address in the base URL. 100.64.0.0/10 is accepted for a listed name.
- **The progress stream, the detection-rule ZIP export and the rule lookup are rate limited.**
- **A rule's source is linked only when it is an http(s) address.**
- **A webhook event id with a `.` is neither signed nor accepted.**
- **`scripts/download_attack.py` without `--release` now fetches the default track's release**, checked
  like `--release`, instead of the unverified latest bundle. A corpus entry may pin its tarball with
  `sha256:`.
