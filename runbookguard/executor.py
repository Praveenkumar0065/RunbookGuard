"""Saga execution: lock, snapshot, apply once, bake, then keep or compensate."""
import time

from .contracts import ActionPlan


def _recover(plan: ActionPlan, plane, before: dict, key: str, emit, reason: str) -> str:
    """Restore the pre-change snapshot when reversible, or escalate on failure/irreversibility."""
    rb = plan.rollback
    if rb.strategy == "restore_snapshot":
        try:
            plane.restore(before, key + ":undo")
        except Exception as exc:
            emit("rollback", f"{reason} Rollback failed ({type(exc).__name__}: {exc}). Paging on-call.")
            return "escalated"
        emit("rollback", f"{reason} Restored snapshot {before}. Paging on-call.")
        return "rolled_back"
    emit("rollback", f"{reason} This action cannot be undone. Paging on-call.")
    return "escalated"


def execute(plan: ActionPlan, plane, locks, emit, sample_delay: float = 0.0) -> str:
    def safe_emit(stage: str, msg: str, **data) -> None:
        try:
            emit(stage, msg, **data)
        except Exception as exc:
            print(f"Audit log failed at {stage} ({type(exc).__name__}): {exc}")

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
        try:
            plane.apply(plan.action.value, plan.params, key)
        except Exception as exc:
            safe_emit("execute", f"Apply failed ({type(exc).__name__}: {exc}); assuming change may have occurred")
            return _recover(plan, plane, before, key, safe_emit, "Apply failed.")
        safe_emit("execute", f"Applied {plan.action.value} {plan.params} (idempotency key {key})")
        rb = plan.rollback
        for i in range(rb.bake_samples):
            time.sleep(sample_delay)
            try:
                renewed = locks.renew(plan.service, token)
            except Exception as exc:
                safe_emit("bake", f"Lease renew failed ({type(exc).__name__}: {exc}); stopping and escalating")
                return "escalated"
            if not renewed:
                safe_emit("bake", "Lease lost during bake; stopping and escalating")
                return "escalated"
            try:
                m = plane.metrics()
                err_rate = m["error_rate"]
                p99_ms = m["p99_ms"]
                breach = err_rate > rb.max_error_rate or p99_ms > rb.max_p99_ms
            except Exception as exc:
                safe_emit("bake", f"Sample {i + 1}/{rb.bake_samples}: monitoring failed ({type(exc).__name__}: {exc})")
                return _recover(plan, plane, before, key, safe_emit, "Monitoring failed.")
            safe_emit("bake", f"Sample {i + 1}/{rb.bake_samples}: error {err_rate:.1%}, "
                              f"p99 {p99_ms:.0f} ms {'BREACH' if breach else 'ok'}", metrics=m)
            if breach:
                return _recover(plan, plane, before, key, safe_emit, "SLO breached.")
        safe_emit("bake", "SLOs held for the whole bake window")
        return "resolved"
    finally:
        try:
            locks.release(plan.service, token)
        except Exception:
            pass
