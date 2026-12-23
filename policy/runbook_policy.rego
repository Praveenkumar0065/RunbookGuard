package runbookguard.policy

import rego.v1

default allow := false

required_approvals := 1 if input.plan.risk_tier == "tier_1"
required_approvals := 2 if input.plan.risk_tier == "tier_2"

deny_reasons contains "idempotency key is missing" if {
    trim_space(input.plan.idempotency_key) == ""
}

deny_reasons contains "idempotency key has already been used" if {
    input.state.idempotency_key_used
}

deny_reasons contains "cooldown window is active" if {
    input.state.cooldown_active
}

deny_reasons contains "lease lock is not held" if {
    not input.state.lease_acquired
}

deny_reasons contains "blast radius exceeds tier cap" if {
    input.plan.risk_tier == "tier_1"
    input.plan.blast_radius > 3
}

deny_reasons contains "blast radius exceeds tier cap" if {
    input.plan.risk_tier == "tier_2"
    input.plan.blast_radius > 1
}

deny_reasons contains "verifier abstained or confidence is too low" if {
    input.plan.verifier_abstained
}

deny_reasons contains "verifier abstained or confidence is too low" if {
    input.plan.verifier_confidence < 0.6
}

deny_reasons contains "insufficient approvals" if {
    count({approver | some approver in input.plan.approvals}) < required_approvals
}

allow if count(deny_reasons) == 0

decision := {
    "allowed": allow,
    "reasons": sort(deny_reasons),
    "required_approvals": required_approvals,
}
