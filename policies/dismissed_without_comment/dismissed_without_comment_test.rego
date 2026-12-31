package compliance_framework.dismissed_without_comment_test

import data.compliance_framework.dismissed_without_comment as policy
import rego.v1

test_comment_passes if {
	count(policy.violation) == 0 with input as {"alerts": [{"state": "dismissed", "dismissed_comment": "not reachable"}]}
}

test_no_comment_fails if {
	count(policy.violation) == 1 with input as {"alerts": [{"state": "dismissed"}]}
}
