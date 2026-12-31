package compliance_framework.runtime_vulnerabilities_open_test

import data.compliance_framework.runtime_vulnerabilities_open as policy

_alert(state, scope, severity) := {
	"state": state,
	"dependency": {"dependency_scope": scope},
	"security_vulnerability": {"severity": severity},
}

test_violate_when_critical_runtime_alert_is_open if {
	policy.violation[{"id": "serious_runtime_vulnerability_open"}] with input as {"alerts": [_alert("open", "runtime", "critical")]}
}

test_violate_when_high_runtime_alert_is_open if {
	policy.violation[{"id": "serious_runtime_vulnerability_open"}] with input as {"alerts": [_alert("open", "runtime", "high")]}
}

test_pass_when_alert_is_for_development if {
	count(policy.violation) == 0 with input as {"alerts": [_alert("open", "development", "critical")]}
}

test_pass_when_alert_is_fixed if {
	count(policy.violation) == 0 with input as {"alerts": [_alert("fixed", "runtime", "critical")]}
}

test_pass_when_severity_is_medium if {
	count(policy.violation) == 0 with input as {"alerts": [_alert("open", "runtime", "medium")]}
}
