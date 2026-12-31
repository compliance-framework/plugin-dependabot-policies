package compliance_framework.security_updates_enabled_test

import data.compliance_framework.security_updates_enabled as policy

test_pass_when_enabled if {
	count(policy.violation) == 0 with input as {"security_updates": {"enabled": true, "paused": false}}
	not policy.skip_reason with input as {"security_updates": {"enabled": true, "paused": false}}
}

test_violate_when_off if {
	policy.violation[{"id": "security_updates_not_active"}] with input as {"security_updates": {"enabled": false, "paused": false}}
}

test_violate_when_paused if {
	policy.violation[{"id": "security_updates_not_active"}] with input as {"security_updates": {"enabled": true, "paused": true}}
}

test_skip_when_unavailable if {
	policy.skip_reason with input as {"alerts": []}
	count(policy.violation) == 0 with input as {"alerts": []}
}
