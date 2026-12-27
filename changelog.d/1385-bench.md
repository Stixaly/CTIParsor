- **The bundle evaluation reads IP ranges again (#1385).** Since ranges are written with `ISSUBSET`, the scorer, which
  read only `=`, counted each of them as missing from the bundle.
