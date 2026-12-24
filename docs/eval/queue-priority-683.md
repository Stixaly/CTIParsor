# Bounded Queue Priority, Aging Fairness, and Lease Recovery (#683)

This evaluation note documents the standalone, thread-safe queue model added
in `pipeline/queue_priority.py`, its deterministic offline simulation harness
`scripts/bench_queue_priority.py`, and the measured comparison between strict
priority scheduling and bounded aging fairness. For how the live service
exposes queue state and what interfaces 1.x guarantees as stable, see
[operations.md](../operations.md) and [support-policy.md](../support-policy.md).

## Design Summary

### Priority bounds and FIFO tie-breaking

`PriorityPolicy` defines a bounded integer scale (defaults shown):

| Constant | Value | Label |
| --- | ---: | --- |
| `PRIORITY_LOW` | `0` | `low` |
| `PRIORITY_NORMAL` | `1` | `normal` (default) |
| `PRIORITY_HIGH` | `2` | `high` |
| `PRIORITY_URGENT` | `3` | `urgent` |

Every enqueued job receives a monotonically increasing `sequence_no` and a
monotonic `enqueued_at` timestamp under `threading.RLock()`. Jobs with equal
effective priority and base priority are claimed deterministically in FIFO
order (`enqueued_at`, then `sequence_no`).

### Aging fairness formula

For a queued job at time `now`, `BoundedPriorityQueue.effective_priority()`
computes:

```text
wait    = max(0.0, now - job.enqueued_at)
boost   = min(int(wait // policy.aging_step_seconds), policy.max_aging_boost)
boosted = min(job.base_priority + boost, policy.max_priority + policy.max_aging_boost)
key     = (-boosted, -job.base_priority, job.enqueued_at, job.sequence_no)
```

The lowest `key` is claimed first. With the default
`aging_step_seconds=60.0` and `max_aging_boost=4`, a waiting `normal` or `low`
job gains one effective priority level every 60 seconds of queue wait up to a
cap of +4 levels.

### Role authorization and audit trail

Only callers whose role is in `PRIORITY_CHANGE_ALLOWED_ROLES`
(`{"admin", "lead_analyst"}`) may:

- enqueue directly above `PRIORITY_NORMAL` (`high` or `urgent`);
- update an existing job's priority via `set_priority()`.

Every checked or rejected priority operation appends an immutable
`PriorityAuditEvent` recording `event_id`, `job_id`, `actor_id`, `actor_role`,
`old_priority`, `new_priority`, `reason`, `outcome`, and `recorded_at`. Allowed
outcomes are:

- `updated`
- `denied_role` (raises `PermissionError`)
- `denied_bounds` (raises `ValueError`)
- `denied_running_non_preemptive` (returns event, leaves job untouched)
- `not_found` (returns event)

### Non-preemption

Once a worker claims a job (`status="running"`) or finishes it
(`status="completed"`), `set_priority()` never interrupts, preempts, or
reassigns it. It records `denied_running_non_preemptive` and returns the audit
event while leaving the job record unchanged.

### Lease recovery preserving fairness

`claim_next()` assigns a lease expiring at `now + policy.lease_seconds`
(default `120.0` s). Workers extend active leases with `renew_lease()` (only if
they own the running job). `recover_expired_leases()` requeues expired running
jobs while preserving their original `enqueued_at`, `sequence_no`,
`base_priority`, and `started_at`, and increments `lease_recoveries`. Recovered
jobs therefore retain all accumulated aging wait time.

### Non-sensitive metadata and metrics

`QueueJob` stores strictly operational scheduling metadata (`job_id`,
`base_priority`, timestamps, `sequence_no`, `status`, `worker_id`, and
`lease_recoveries`) — never report titles, filenames, texts, or other CTI
content. `wait_metrics()` returns strictly numeric `ClassWaitMetrics` per
priority class (`queued_count`, `running_count`, `completed_count`,
`avg_wait_seconds`, `p95_wait_seconds`, `max_wait_seconds`). Wait percentiles
are computed over claimed jobs using nearest-rank p95.

## Observed Simulation Results

Running `scripts/bench_queue_priority.py` executes a deterministic 40-step
discrete-time simulation (800.0 s horizon, `service_seconds=20.0`,
`high_arrival_interval=20.0`, 1 initial `high` job at `t=0`, 40 `high` jobs
enqueued in total, 1 `urgent` job injected at step 20 / `t=400.0` s, and 4
initial ordinary jobs: `ord-low-01`, `ord-low-02`, `ord-norm-01`,
`ord-norm-02`). This load shape is inspired by the queue profiles tracked in
#710.

Observed output from `scripts/bench_queue_priority.py --json`:

| Scenario | Max Boost | Ordinary Completed | Ordinary Starved | Normal Avg / p95 / Max Wait (s) | Low Avg / p95 / Max Wait (s) | High Avg / p95 / Max Wait (s) | Urgent Wait (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `A_strict_no_aging` | `0` | `0/4` | `4` | `0.0 / 0.0 / 0.0` (0 claimed) | `0.0 / 0.0 / 0.0` (0 claimed) | `9.7436 / 20.0 / 20.0` (39 completed, 1 queued) | `0.0` |
| `B_bounded_with_aging` | `4` | `4/4` | `0` | `130.0 / 140.0 / 140.0` (2 completed) | `210.0 / 240.0 / 240.0` (2 completed) | `74.8571 / 100.0 / 100.0` (35 completed, 5 queued) | `0.0` |

Per-job completion trace in `B_bounded_with_aging`:

- `ord-norm-01`: waited `120.0` s, completed at `140.0` s
- `ord-norm-02`: waited `140.0` s, completed at `160.0` s
- `ord-low-01`: waited `180.0` s, completed at `200.0` s
- `ord-low-02`: waited `240.0` s, completed at `260.0` s

First 10 jobs completed:

- `A_strict_no_aging`: `high-001` through `high-010` (all 4 ordinary jobs remained queued at `t=800.0` s).
- `B_bounded_with_aging`: `high-001`, `high-002`, `high-003`, `high-004`, `high-005`, `high-006`, `ord-norm-01`, `ord-norm-02`, `high-007`, `ord-low-01`.

### Saturation tie-break limit observed

During evaluation, seeding a larger initial overload (2 initial `high` jobs,
6 ordinary jobs, and an `urgent` job at step 5 under 100% arrival rate) pushed
`high` queue wait to `120.0` s. At that point, `high` jobs gained `+2` aging
boost (`boosted = 2 + 2 = 4`), tying the capped `low` jobs (`boosted = 0 + 4 = 4`).
Because the sort key breaks ties on `-job.base_priority` before
`enqueued_at`, `high` jobs won the tie-break and `ord-low-01` / `ord-low-02`
remained queued while `ord-norm-01` through `ord-norm-04` completed. In
production, sustained high-priority wait exceeding
`(max_aging_boost - (high - low)) * aging_step_seconds` requires admission
control, additional worker capacity, or a higher `max_aging_boost` /
base-priority-neutral tie-break.

## CLI Usage

```bash
python scripts/bench_queue_priority.py
python scripts/bench_queue_priority.py --json
python scripts/bench_queue_priority.py --out-json /tmp/queue-683.json --out-md /tmp/queue-683.md
python scripts/bench_queue_priority.py --help
```

## Scope Limits

- This change is an isolated in-memory model and offline simulation.
- It adds **no** PostgreSQL migration and modifies **no** `api/worker.py`, HTTP
  API, or CLI contract.
- It does not claim end-to-end multi-worker PostgreSQL throughput or latency;
  integration with the persistent job store remains out of scope for #683.
