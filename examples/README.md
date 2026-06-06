# Examples

These examples use safe mock data only.

## Create A Demo Repository

```bash
python3 -m guardtower demo-fixture --output ./demo-guardtower-repo
```

## Run A Passing Control Check

```bash
python3 -m guardtower control-check --branch draft/repo-ops/demo --head HEAD --passed-gate unit --passed-gate lint --isolated-branch --guard-lock-verified --summary
```

Expected result:

```json
{
  "passed": true,
  "policy_allowed": true,
  "risk_verdict": "pass",
  "ruleset_passed": true,
  "secret_scan_passed": true
}
```

## Parse Mock Security Evidence

```bash
python3 -m guardtower parse-security --source sarif --input ./examples/sample_sarif.json
```

## Assess Mock Risk Evidence

```bash
python3 -m guardtower risk-assess --security-report ./examples/sample_security_report.json
```
