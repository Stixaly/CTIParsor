# Offline evaluation of network-traffic flow proposals (#1388)

## Scope

This document summarizes the standalone offline evaluation harness for proposing
`network-traffic` observables in review when a CTI report specifies an explicit
destination (and optionally a source, protocol, and port), building on the
STIX 2.1 conventions established in
[ADR-0069](../adr/0069-the-ui-the-policy-and-stage5-say-what-ships.md) and
[network_traffic.py](../../pipeline/network_traffic.py).

The harness is pure standard library and does **not** modify `pipeline/*`,
`api/*`, `frontend/`, or `contract/`:

- Module: [network_traffic_flow_eval.py](../../evaluation/network_traffic_flow_eval.py)
- CLI: [eval_network_traffic_flows.py](../../scripts/eval_network_traffic_flows.py)
- Tests: [test_issue_1388.py](../../tests/test_issue_1388.py)

All built-in fixtures use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), and RFC 2606 (`.example`)
documentation identifiers exclusively.

## Compared strategies

1. **`naive_first_host`** — simulates passing raw prose or table lines directly
   to the manual-entry first-host rule from
   [network_traffic.py](../../pipeline/network_traffic.py). It reads the first
   recognized host as `dst_ref` without separating source vs. destination roles,
   table column headers, negation, or multi-destination ambiguity.
2. **`flow_aware_review`** — separates prose directional sides (`->`, `=>`, `→`,
   and `to` / `from` prepositions) and Markdown table columns by semantic header
   (`Source`, `Destination`, `Protocol`, `Port`, `Service`, `Flow`) before
   reusing host/port/protocol parsing conventions. It preserves exact verbatim
   character spans and quotes, abstains explicitly on ambiguity or negation
   while preserving isolated observables, and never infers application protocols
   from port numbers or maliciousness/attribution from flow presence alone.

## Findings on the 20-scenario synthetic corpus (`seed=1388`)

| Metric | `naive_first_host` | `flow_aware_review` |
| --- | ---: | ---: |
| Correctly reconstructed flows | 9 / 13 | 13 / 13 |
| Flow precision | 0.5000 | 1.0000 |
| Flow recall | 0.6923 | 1.0000 |
| Flow F1 | 0.5806 | 1.0000 |
| Direction inversions | 3 | 0 |
| Fabricated ports | 5 | 0 |
| Fabricated protocols | 5 | 0 |
| Invalid ports dropped | 2 | 2 |
| Correct abstentions | 2 / 7 | 7 / 7 |
| Isolated observables preserved | 1 / 10 | 10 / 10 |
| Exact span & quote matches | 20 / 20 | 20 / 20 |
| Maliciousness inferences | 0 | 0 |
| Attribution inferences | 0 | 0 |
| Destination objects reused | 1 | 3 |
| Duplicate destination objects | 0 | 0 |
| Dangling references | 0 | 0 |
| Rebuild deterministic | True | True |
| Decisions preserved | True | True |

## Key safety and integration observations

1. **Direct reuse of first-host manual parsing inverts flow direction.** On
   `198.51.100.10 -> 192.0.2.7 (tcp/443)`,
   `198.51.100.22:51420 -> 203.0.113.9:8443 via tcp`, and the standard
   `Source | Destination` table row, `naive_first_host` promoted the source host
   to `dst_ref` (3 direction inversions, and captured ephemeral source port
   `51420`). Separating source and destination roles first eliminates all
   inversions.
2. **Swapped table headers require header-based column mapping.** When a table
   orders columns as `Destination | Source`, reading left to right fails.
   Header-driven resolution extracts the exact source, destination, protocol,
   and port without inferring `dns` from port `53`.
3. **Zero port-to-application-protocol fabrication.** Port `443` alone produces
   only the IP network layer (`ipv4` or `ipv6`), never `tcp`, `https`, or `tls`,
   unless those words appear explicitly outside host tokens.
4. **Domain labels containing protocol substrings.** Stripping matched host
   tokens before scanning protocol words prevents `tcp-portal.example` or
   `http-gateway.example` from fabricating `tcp` or `http`.
5. **IPv6 boundary safety.** Attempting full-address parsing before
   `host:port` splitting keeps bare `2001:db8::1:443` intact with no fabricated
   port, while bracketed `[2001:db8::1]:443` cleanly separates host and port.
6. **RFC 2606 `.example` TLD gap in production helper.** In
   [tlds.py](../../pipeline/detection/tlds.py), `GTLDS` does not include
   `example`. The standalone harness adds `example` to its local allow-list so
   RFC 2606 documentation domains can be evaluated offline without touching
   production code.
7. **Review lifecycle & reference integrity.** The offline UUIDv5 bundle
   simulator verifies that accepting a proposed flow reuses the existing
   destination observable (3 reused, 0 duplicates), rejecting a flow leaves
   0 dangling references while keeping isolated observables intact, and a second
   rebuild replaying analyst decisions is byte-identical.

## Reproducing

```bash
python scripts/eval_network_traffic_flows.py
python scripts/eval_network_traffic_flows.py --json-out eval_1388.json --markdown-out eval_1388.md
python scripts/eval_network_traffic_flows.py --input custom_scenarios.json --seed 42 --json
```

Invalid input files, malformed scenario entries, or negative `--seed` values
exit with status code `2` and emit an error message on `stderr`.

## Limitations

This harness evaluates a controlled synthetic corpus of 20 prose and Markdown
table scenarios. It does not measure recall or precision on real PDF layouts,
OCR noise, multi-sentence coreference, or complex HTML/Word tables, and it
does not invoke Stage 2 extraction, Stage 4 mapping, or Stage 5 schema
validation. Production integration should be benchmarked on real annotated
reports before enabling automatic flow proposals in review.
