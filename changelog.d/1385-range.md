- **An Indicator of an IP range matches the addresses in the range (#1385).** Its pattern
  now uses `ISSUBSET`, for IPv4 and IPv6; with `=` it matched only an object whose value was
  the range itself. The id of such an Indicator changes with its pattern, and one already in a
  supplied STIX bundle stays beside the new one.
