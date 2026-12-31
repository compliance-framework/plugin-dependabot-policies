package compliance_framework.dismissed_without_comment

import rego.v1

without_comment := [alert |
	some alert in input.alerts
	alert.state == "dismissed"
	object.get(alert, "dismissed_comment", "") == ""
]

violation[{"id": "dismissed_without_comment"}] if {
	count(without_comment) > 0
}

title := "Dismissed Dependabot alerts say why they were dismissed"

description := "Every dismissed alert has a comment that explains the dismissal."
