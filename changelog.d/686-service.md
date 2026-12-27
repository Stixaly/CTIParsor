- **Service benchmark (#686).** `scripts/service_bench.py run` times job claim, finalize, bundle delivery
  and bundle rebuild on a synthetic dataset, in a scratch PostgreSQL schema that it drops afterwards, and
  `compare` judges two results of the same machine and dataset. It makes no LLM or network call, and it never
  reads `DATABASE_URL`: it needs `CTIPARSOR_BENCH_DATABASE_URL`.
