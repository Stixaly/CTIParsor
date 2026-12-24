- **The OpenCTI preview no longer announces a join the import does not make
  (#1142).** OpenCTI finds "Café" when asked for "CAFE", but its import creates a
  second object. Such an object is now `new`, with a `reason` that says the name
  exists with other accents or letter forms. `scripts/check_opencti_preview.py` compares the
  preview with a real import on a throwaway OpenCTI, for the four states.
