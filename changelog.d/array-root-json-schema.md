- **Stages 3d and 3t no longer fail on a server that wants an object at the root of a JSON schema.** Their
  answers are lists. Since #955 the OpenAI-compatible providers (vLLM, Ollama, LM Studio, Mistral, Gemini) were sent
  that list as a `response_format` schema, which a server enforcing OpenAI's rule refuses with a 400, losing every
  3d and 3t call. These two calls are now sent without a schema and parsed and repaired as before #955; every other
  call keeps its constraint, and Anthropic keeps `output_config.format`. The run settings list `verify_3d` and
  `type_3t` under `json_schema.calls` only where they are constrained, so a checkpoint does not resume across the
  change. Covered by `tests/test_array_root_json_schema.py`.
