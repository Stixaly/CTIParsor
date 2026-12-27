- **The verification of relationships knows who "the group" is (#951).** With `COREF_RESOLUTION` on, the Stage 3d prompt
  lists the resolved expressions that mean an end of the relationships it checks; without any, the prompt does not
  change. A relationship whose quote relies on an expression that can mean two entities waits for review, with the
  reason "quote does not say which entity it refers to". `COREF_RESOLUTION` stays off by default.
