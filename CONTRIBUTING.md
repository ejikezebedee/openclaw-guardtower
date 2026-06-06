# Contributing

Thanks for improving OpenClaw GuardTower. This project is defensive-only and
focused on repository governance, secure automation, and audit evidence.

## Development

Run the focused test suite:

```bash
python3 -m pytest tests/test_guardtower.py
```

Run a compile check:

```bash
python3 -m compileall -q guardtower tests/test_guardtower.py
```

Run a clean control-flow smoke test:

```bash
python3 -m guardtower control-check --branch draft/repo-ops/demo --head HEAD --passed-gate unit --passed-gate lint --isolated-branch --guard-lock-verified --summary
```

## Contribution Rules

- Keep changes defensive and auditable.
- Do not add exploit workflows, credential harvesting, stealth, persistence, or evasion.
- Do not add live credentials, tokens, private URLs, or machine-specific paths.
- Prefer standard-library Python unless a dependency is clearly justified.
- Add focused tests for new behavior.
- Keep external publishing, remote PR creation, and deployment approval-gated.

## Pull Request Checklist

- Tests pass.
- Documentation is updated when CLI behavior changes.
- Findings are masked when sensitive-looking values are detected.
- New examples use safe mock data only.
- Security-relevant changes include rationale and expected failure modes.
