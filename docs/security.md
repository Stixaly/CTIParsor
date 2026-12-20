# Security notes

Short, dated notes about one specific guarantee each, kept next to the ADRs that
decided them. The overall security model is [SECURITY.md](../SECURITY.md).

## 2026-12-19 — requests that carry an API key never follow a redirect (#1195)

`urllib.request.urlopen` follows 301/302/303/307/308 with its default
`HTTPRedirectHandler`, which recopies the request's headers — including
`Authorization: Bearer <API key>` — to whatever host the `Location` header
names. The local-host check that gates the install diagnostic's probes
(`pipeline.egress.is_local`, ADR-0112) covers only the first host, so a local
server answering 302 leaked the configured key to the redirect's target.

Since this date, every request that carries a key is opened with
`pipeline.vlm._OPENER`, an opener built without `HTTPRedirectHandler`: a 3xx
raises `pipeline.vlm.RedirectRefused`, the redirect's host is never contacted,
and the diagnostic reports the probe as
`unreachable: redirect refused (HTTP <code>)` (amendment to ADR-0112).
`tests/test_issue_1195.py` covers it with two loopback servers and fake key
values only.
