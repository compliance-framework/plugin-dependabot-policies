# SSH policies for use in Compliance Framework Local SSH Plugin

## Requirements

Install [opa](https://www.openpolicyagent.org/docs/latest/#running-opa) for testing & building the bundles.

## Testing


```shell
opa test policies
```

### With the plugin

`opa test` uses inputs that somebody wrote by hand. The CI job `plugin` takes them from
[plugin-dependabot](https://github.com/compliance-framework/plugin-dependabot): it runs the plugin, at the head of its `main`
branch, against an emulator of the GitHub API, and checks what each policy says of a number of states of GitHub.

The states are in the plugin's repo: `e2e/scenarios/plugin-dependabot-policies/<check>/*.yaml`, and an entry for each policy in
`checks.json` there. The job warns about a policy that has none. Merge a new policy here first, and then add its scenarios there.

To run it on your machine, with the programs that the
[plugin's README](https://github.com/compliance-framework/plugin-dependabot#testing-against-the-emulator) names in `PATH`:

```shell
../plugin-dependabot/e2e/check.sh policies bundled .
```

## Bundling

Policies are built into bundle to make distribution easier. 

You can easily build the policies by running 
```shell
opa build -b policies -o dist/bundle.tar.gz
```

## Running policies locally

```shell
opa eval -I -b policies -f pretty data.compliance_framework.local_ssh <<EOF 
{
  "passwordauthentication": [
    "yes"
  ],
  "permitrootlogin": [
    "with-password"
  ],
  "pubkeyauthentication": [
    "no"
  ]
}
EOF
```

## Writing policies.

Policies are written in the [Rego](https://www.openpolicyagent.org/docs/latest/policy-language/) language.

```rego
package ssh.deny_password_auth

import future.keywords.in

violation[{
    "title": "Host SSH is using password authentication.",
    "description": "Host SSH should not use password, as this is insecure to brute force attacks from external sources.",
    "remarks": "Migrate to using SSH Public Keys, and switch off password authentication."
}] {
	"yes" in input.passwordauthentication
}
```
