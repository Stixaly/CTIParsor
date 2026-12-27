# IP ranges and claims read back from OpenCTI (issues #1385 and #954)

Does OpenCTI keep the network of an IP range, and does it still say that the report denies a link? Checked on
2026-12-27 on OpenCTI 7.261215.0, a local test server, with the matching `pycti`.

The bundle comes from Stage 4 at `2be4bfe5`, on invented sentences: two single addresses, two ranges, and one
threat actor with six malware families, one per status of a claim. `scripts/opencti_import_bundle.py` imported it
twice and read it back.

## Result

All 28 objects are found, none refused, and the second import changes nothing.

| Indicator pattern | Read back | Observable |
|---|---|---|
| `[ipv4-addr:value = '45.77.12.9']` | The same | `45.77.12.9` |
| `[ipv4-addr:value ISSUBSET '185.220.101.0/24']` | The same | `185.220.101.0/24` |
| `[ipv6-addr:value = '2a0e:b107:43::7']` | The same | `2a0e:b107:43::7` |
| `[ipv6-addr:value ISSUBSET '2a0e:b107:42::/48']` | The same | `2a0e:b107:42::/48` |

| Claim | What the description says in OpenCTI | Confidence |
|---|---|---:|
| Affirmed, certain, current | Nothing added | 100 |
| Hypothetical | The report gives it as a hypothesis, not a fact. | 100 |
| Probable | The report gives it as probable, not certain. | 100 |
| Past | The report places it in the past. | 100 |
| Third party | The report attributes it to a third party. | 100 |
| Denied | The report **denies** this link. | 100 |

OpenCTI drops the `x_assertion_*` properties of the six relationships: the sentence in the description is the only
place where an analyst reads the status there.

One check of the tool fails: it finds a second object named "CTIParsor". It is an organization that an earlier test
left on the server on 2026-12-22, not an effect of this bundle, whose author is a system.

## Limits

- One version of OpenCTI.
- A denied or doubtful link keeps the confidence of a sure one. Whether to cap it is the decision of #1047.
- The check does not cover what a detection tool does with `ISSUBSET`.
