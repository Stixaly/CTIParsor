- **Two corrections for false malware names, checked on other reports (#936).** `campaign_fp_936 --annoctr-run`
  applies them, unchanged, to an AnnoCTR dev run. The CyNER threshold brings nothing there and is not adopted.
  Dropping the malware that only spaCy proposes removes 25 false names and no right one; it is not switched on yet.
