package compliance_framework.security_updates_enabled

risk_templates := [{
	"name": "Dependabot security updates are off or paused",
	"title": "Known Vulnerabilities Are Not Fixed Automatically",
	"statement": "Without Dependabot security updates, nobody gets a pull request that fixes a vulnerable dependency, so known vulnerabilities stay in the code until somebody looks at the alerts and updates by hand.",
	"likelihood_hint": "moderate",
	"impact_hint": "moderate",
	"violation_ids": ["security_updates_not_active"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-1395",
		"title": "Dependency on Vulnerable Third-Party Component",
		"url": "https://cwe.mitre.org/data/definitions/1395.html",
	}],
	"remediation": {
		"title": "Turn Dependabot security updates on",
		"description": "Enable Dependabot security updates for the repository, and take them up again where GitHub paused them.",
		"tasks": [
			{"title": "Navigate to the repository's Settings > Advanced Security"},
			{"title": "Enable 'Dependabot security updates'"},
			{"title": "Merge or close Dependabot's open pull requests where the updates are paused"},
		],
	},
}]

_state := object.get(input, "security_updates", null)

skip_reason := "The state of the security updates is unavailable (the plugin version may not collect it, or the credential may lack the Administration permission)" if {
	not is_object(_state)
}

_active if {
	_state.enabled == true
	_state.paused == false
}

violation[{"id": "security_updates_not_active"}] if {
	not skip_reason
	not _active
}

title := "Dependabot security updates are active"
description := "Dependabot security updates must be enabled for the repository, and not paused, so that vulnerable dependencies get a pull request with the fix."
