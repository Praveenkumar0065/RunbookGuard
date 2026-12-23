"""Saga execution: lock, snapshot, apply once, bake, then keep or compensate."""
import time

from .contracts import ActionPlan


def execute(plan: ActionPlan, plane, locks, emit, sample_delay: float = 0.0) -> str:
    token = locks.acquire(plan.service)
    if token is None:
        emit("execute", "Another change holds the lock; nothing was done")
        return "blocked"
    try:
        before = plane.snapshot()
        key = f"{plan.incident_id}:{plan.digest()}"
        emit("execute", f"Lock acquired (fence {token}). Pre-change snapshot saved: {before}")
        if not locks.renew(plan.service, token):
            emit("execute", "Lease lost before write; aborting")
            return "blocked"
        plane.apply(plan.action.value, plan.params, key)
        emit("execute", f"Applied {plan.action.value} {plan.params} (idempotency key {key})")
        rb = plan.rollback
        for i in range(rb.bake_samples):
            time.sleep(sample_delay)
            if not locks.renew(plan.service, token):
                emit("bake", "Lease lost during bake; stopping and escalating")
                return "escalated"
            m = plane.metrics()
            breach = m["error_rate"] > rb.max_error_rate or m["p99_ms"] > rb.max_p99_ms
            emit("bake", f"Sample {i + 1}/{rb.bake_samples}: error {m['error_rate']:.1%}, "
                         f"p99 {m['p99_ms']:.0f} ms {'BREACH' if breach else 'ok'}", metrics=m)
            if breach:
                if rb.strategy == "restore_snapshot":
                    plane.restore(before, key + ":undo")
                    emit("rollback", f"SLO breached. Restored snapshot {before}. Paging on-call.")
                    return "rolled_back"
                emit("rollback", "SLO breached and this action cannot be undone. Paging on-call.")
                return "escalated"
        emit("bake", "SLOs held for the whole bake window")
        return "resolved"
    finally:
        locks.release(plan.service, token)
