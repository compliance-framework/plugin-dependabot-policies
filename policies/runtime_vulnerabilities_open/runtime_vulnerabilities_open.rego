package compliance_framework.runtime_vulnerabilities_open

import future.keywords.in

risk_templates := [{
	"name": "Serious vulnerability in a dependency that runs in production",
	"title": "Repository Runs a Dependency With an Open Critical or High Severity Vulnerability",
	"statement": "A vulnerable runtime dependency is part of what is deployed, so an attacker can reach the flaw through the software itself. A development dependency only runs while the software is built and tested.",
	"likelihood_hint": "high",
	"impact_hint": "high",
	"violation_ids": ["serious_runtime_vulnerability_open"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-1395",
		"title": "Dependency on Vulnerable Third-Party Component",
		"url": "https://cwe.mitre.org/data/definitions/1395.html",
	}],
	"remediation": {
		"title": "Update the runtime dependencies that have critical or high severity alerts",
		"description": "Update each affected runtime dependency to a version without the vulnerability, or replace it.",
		"tasks": [
			{"title": "Filter the repository's Dependabot alerts by runtime scope and critical or high severity"},
			{"title": "Update each dependency to the first patched version"},
			{"title": "Replace dependencies that have no patched version"},
		],
	},
}]

serious_runtime_alerts := [alert |
	some alert in input.alerts
	alert.state == "open"
	alert.dependency.dependency_scope == "runtime"
	alert.security_vulnerability.severity in {"critical", "high"}
]

violation[{"id": "serious_runtime_vulnerability_open"}] if {
	count(serious_runtime_alerts) > 0
}

title := "No open critical or high severity vulnerabilities in runtime dependencies"
description := sprintf("Open critical or high severity alerts for runtime dependencies: %d. The policy allows none.", [count(serious_runtime_alerts)])
