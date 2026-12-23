package runbookguard

import rego.v1

tiers := {"annotate": 0, "restart_pods": 1, "scale": 1, "rollback_deploy": 2, "shift_traffic": 2}

runbooks := {
	"annotate@v1": "annotate",
	"rolling-restart@v2": "restart_pods",
	"scale-out@v1": "scale",
	"rollback-deploy@v1": "rollback_deploy",
	"shift-region@v1": "shift_traffic",
}

default tier := 2

tier := tiers[input.plan.action]

deny contains "action is not on the allowlist" if not tiers[input.plan.action] >= 0

deny contains "runbook does not permit this action" if not runbook_matches

deny contains "restart exceeds 25% of pods" if {
	input.plan.action == "restart_pods"
	input.plan.params.count > max([1, floor(input.context.replicas * 0.25)])
}

deny contains "restart needs at least 2 replicas and a positive count" if {
	input.plan.action == "restart_pods"
	not valid_restart
}

deny contains "scale must stay between current and 1.5x current replicas" if {
	input.plan.action == "scale"
	not valid_scale
}

deny contains "traffic shift must be between 1 and 20 percent" if {
	input.plan.action == "shift_traffic"
	not valid_shift
}

deny contains "rollback target is not the previous known version" if {
	input.plan.action == "rollback_deploy"
	not input.plan.params.to_version == input.context.previous_version
}

deny contains "service is in cooldown" if not input.context.seconds_since_last_change >= 600

deny contains "tier 1 needs verified confidence of at least 0.80" if {
	tier == 1
	not input.context.confidence >= 0.80
}

deny contains "change has no recovery plan" if {
	tier > 0
	not input.plan.rollback.strategy in {"restore_snapshot", "escalate_only"}
}

runbook_matches if runbooks[input.plan.runbook] == input.plan.action

valid_restart if {
	input.context.replicas >= 2
	input.plan.params.count >= 1
}

valid_scale if {
	input.plan.params.replicas >= input.context.replicas
	input.plan.params.replicas <= input.context.replicas * 1.5
}

valid_shift if {
	input.plan.params.percent >= 1
	input.plan.params.percent <= 20
}

default allow := false

allow if count(deny) == 0

default requires_approval := false

requires_approval if tier >= 2

decision := {"allow": allow, "requires_approval": requires_approval, "tier": tier, "reasons": sort([r | some r in deny])}
