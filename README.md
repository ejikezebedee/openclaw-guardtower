# OpenClaw GuardTower

![OpenClaw GuardTower hero](./assets/guardtower-hero.png)

**Policy gates for the age of AI-assisted code.**

OpenClaw GuardTower is an open-source, defensive repository-governance toolkit
for teams that want the speed of agentic coding without giving up review,
traceability, or control. It turns automated repository changes into evidence:
what changed, who or what initiated it, which gates passed, what risk remains,
and whether the change is safe to move forward.

GuardTower combines policy-as-code, local repository rules, secret scanning,
prompt-injection quarantine, scanner output normalization, provenance evidence,
and risk intelligence into one command-native workflow.

It is built for maintainers, security engineers, platform teams, and AI tooling
builders who believe open-source automation should be fast, inspectable, and
hard to abuse.

## Why It Exists

AI coding agents can move quickly, but repositories still need boundaries:

- Main branches should not be modified just because an agent can run commands.
- Untrusted issue and PR text should not become shell instructions.
- Secret-like values should be blocked before they reach commits.
- Security scanner output should become clear release decisions.
- Every automated change should leave portable evidence behind.

GuardTower gives open-source projects a local-first control plane for that work.

## What It Does

- Blocks risky repository modifications until quality gates pass.
- Keeps automated changes on isolated draft branches.
- Mirrors GitHub-style rules locally before remote enforcement.
- Scans scoped files for secret-like material and masks findings.
- Quarantines untrusted issue, PR, and model text before it reaches shell logic.
- Normalizes SARIF/CodeQL, Semgrep, Gitleaks, OSV, and Scorecard output.
- Produces compliance JSON, Markdown reports, and release risk verdicts.
- Ships with a safe local demo fixture using mock risks only.

## Community Principles

- Defensive by default.
- Local-first before hosted.
- Evidence over trust.
- Clear failure modes over silent automation.
- Small, composable modules over opaque platforms.
- No exploit workflows, credential harvesting, stealth, persistence, or evasion.

## Modules

- `commit_guard.py` runs strict pre-flight checks before any automated code
  modification is allowed. It blocks when the worktree is dirty or when any
  configured lint/test gate fails. Successful gates write a short-lived guard
  lock bound to the current branch, HEAD, worktree state, and gate fingerprint.
- `command_policy.py` provides the modification-command interceptor. It blocks
  commit, stage, branch mutation, merge, reset, and related commands until a
  fresh guard lock is verified.
- `pr_isolation.py` creates isolated draft branches only after the guard has
  passed. Candidate refactors stay in short-lived branch structures instead of
  touching primary baselines directly.
- `policy_engine.py` returns structured allow/deny decisions with risk, reason,
  actor, command, branch, HEAD, and evidence.
- `ruleset_mirror.py` mirrors GitHub-style repository protections locally:
  protected branches, required gates, blocked paths, secret-scan requirements,
  and provenance requirements.
- `secret_scan.py` provides a masked dependency-free secret gate for staged
  snippets and scoped text files.
- `provenance.py` emits portable evidence bundles for guarded changes so later
  signing or artifact attestation can be added without redesigning the core.
- `enterprise_adapters.py` defines heavyweight adapter contracts for GitHub,
  SAST, secret scanners, Scorecard, SLSA, and signing integrations.
- `agent_firewall.py` quarantines untrusted issue, PR, comment, or
  model-generated text before it can influence shell or repository actions.
- `compliance_report.py` bundles policy, ruleset, secret, provenance, adapter,
  and firewall evidence into one audit report.
- `control.py` runs the complete GuardTower control flow in one command.
- `demo_fixture.py` creates a safe local demo repository with mock risks.
- `github_adapter.py` inspects local GitHub metadata and prepares approval-gated
  draft PR bodies without publishing externally.
- `security_parsers.py` normalizes CodeQL/SARIF, Semgrep, Gitleaks, OSV, and
  OpenSSF Scorecard JSON into one finding model.
- `risk_intelligence.py` ranks compliance and scanner findings into maintainer
  release verdicts, risk scores, and remediation order.
- `report_renderer.py` renders public Markdown compliance reports.
- `cli.py` exposes the native command interface.
- `plugin.json` stores the manifest and governance policy.

## Execution

Run guard gates:

```bash
python3 -m guardtower --gate "python3 -m pytest" --gate "python3 -m ruff check ." preflight
```

Check whether a modifying command is allowed:

```bash
python3 -m guardtower intercept git commit -m "candidate"
```

Run a structured policy decision:

```bash
python3 -m guardtower policy-check --actor agent --action commit --branch draft/repo-ops/demo --head HEAD --guard-lock-verified --gates-passed --isolated-branch
```

Run a scoped masked secret scan:

```bash
python3 -m guardtower secret-scan ./plugin.json
```

Run the full GuardTower control flow:

```bash
python3 -m guardtower control-check --branch draft/repo-ops/demo --head HEAD --passed-gate unit --passed-gate lint --isolated-branch --guard-lock-verified --summary
```

Create a safe demo fixture:

```bash
python3 -m guardtower demo-fixture --output ./demo-guardtower-repo
```

Inspect local GitHub readiness:

```bash
python3 -m guardtower github-inspect --path .
```

Normalize a security engine report:

```bash
python3 -m guardtower parse-security --source sarif --input ./report.sarif
```

Prioritize release risk from normalized evidence:

```bash
python3 -m guardtower risk-assess --security-report ./normalized-security.json --compliance-report ./compliance.json
```

Create a guarded draft branch:

```bash
python3 -m guardtower --gate "python3 -m pytest" draft-isolate --branch-prefix draft/repo-ops
```

## Open-Source Release Notes

- Standard-library Python only.
- No private credentials or session identifiers.
- No machine-specific setup requirements.
- Paths in examples are relative or command-native.
- Publishing, deployment, and remote PR creation stay explicitly approval-gated.

## Layout Blueprint

```text
guardtower/
  plugin.json          # OpenClaw-native manifest and governance policy
  agent_firewall.py    # untrusted text quarantine for agentic workflows
  compliance_report.py # audit-ready evidence bundle
  command_policy.py    # command interceptor for guarded modification commands
  commit_guard.py      # strict lint/test pre-flight and verified guard lock
  control.py           # unified inspect-policy-scan-report flow
  demo_fixture.py      # safe local mock-risk demo repository creator
  github_adapter.py    # local GitHub metadata checks and draft PR body builder
  enterprise_adapters.py # heavyweight optional integration catalog
  policy_engine.py     # structured allow/deny decisions with evidence
  pr_isolation.py      # ephemeral draft branch staging routine
  provenance.py        # portable operation evidence bundles
  risk_intelligence.py # release verdicts, risk scores, remediation priority
  ruleset_mirror.py    # local mirror of GitHub-style repository protections
  security_parsers.py  # SARIF/Semgrep/Gitleaks/OSV/Scorecard normalization
  secret_scan.py       # masked local secret scanning gate
  cli.py               # python3 -m guardtower entrypoint
tests/system/
  test_guardtower.py   # standard-library unit coverage for guard decisions
```

## GuardTower Direction

The core design is evidence-first: no agentic code operation should be trusted
only because it ran. It should carry a policy decision, gate evidence,
provenance, secret-clean proof, isolated branch containment, firewall review,
an audit-ready compliance bundle, and a prioritized risk intelligence verdict.

## Project Status

GuardTower is pre-release open-source software. It is defensive-only and built
for repository governance, secure automation, and audit evidence. It does not
perform exploitation, credential harvesting, stealth, persistence, evasion, or
unauthorized access.

## Get Involved

GuardTower is looking for contributors who care about secure AI-assisted
development and practical open-source governance.

Good first contribution areas:

- GitHub Actions examples
- SBOM parser support
- Additional scanner fixtures
- Policy pack examples
- Markdown report improvements
- Documentation for real-world maintainer workflows

Useful advanced contribution areas:

- SLSA provenance adapter
- Sigstore signing adapter
- Multi-repository compliance summaries
- SPDX and CycloneDX evidence import
- CI/CD integrations that preserve human approval gates

If you are building agentic coding tools, repository security tooling, or
developer-platform automation, GuardTower is meant to be a shared defensive
layer you can inspect, extend, and improve.
