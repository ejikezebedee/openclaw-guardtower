"""Command-line entrypoint for guarded repository operations."""

from __future__ import annotations

import argparse
from pathlib import Path
import json
import sys

from .command_policy import CommandPolicy
from .commit_guard import CommitGuard, GuardConfig, GuardError, build_gates
from .control import ControlConfig, GuardTowerControl, result_summary
from .demo_fixture import create_demo_fixture
from .github_adapter import GitHubMetadataAdapter
from .policy_engine import GuardTowerPolicyEngine, RepoActionContext
from .pr_isolation import DraftIsolationConfig, IsolationError, PRDraftIsolation
from .risk_intelligence import RiskIntelligenceEngine
from .ruleset_mirror import Ruleset, RulesetMirror
from .security_parsers import SecurityOutputParser
from .secret_scan import SecretScanner


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m guardtower")
    parser.add_argument("--repo-root", default=".", help="Repository root to guard.")
    parser.add_argument(
        "--gate",
        action="append",
        default=[],
        help="Quality gate command. Repeat for lint and tests.",
    )
    parser.add_argument("--gate-timeout", type=int, default=300)

    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("preflight", help="Run guard gates and write lock if allowed.")

    intercept = subcommands.add_parser("intercept", help="Check whether a command is allowed.")
    intercept.add_argument("argv", nargs=argparse.REMAINDER)

    policy = subcommands.add_parser("policy-check", help="Run a structured GuardTower policy decision.")
    policy.add_argument("--actor", default="agent")
    policy.add_argument("--action", required=True)
    policy.add_argument("--branch", required=True)
    policy.add_argument("--head", required=True)
    policy.add_argument("--guard-lock-verified", action="store_true")
    policy.add_argument("--gates-passed", action="store_true")
    policy.add_argument("--isolated-branch", action="store_true")
    policy.add_argument("--secret-findings", type=int, default=0)
    policy.add_argument("--dependency-risk", default="unknown")

    secret_scan = subcommands.add_parser("secret-scan", help="Run masked secret scanning over scoped files.")
    secret_scan.add_argument("path", nargs="+")

    ruleset = subcommands.add_parser("ruleset-check", help="Validate a candidate against local repository rules.")
    ruleset.add_argument("--ruleset-json")
    ruleset.add_argument("--branch", required=True)
    ruleset.add_argument("--changed-path", action="append", default=[])
    ruleset.add_argument("--passed-gate", action="append", default=[])
    ruleset.add_argument("--isolated-branch", action="store_true")
    ruleset.add_argument("--secret-scan-passed", action="store_true")
    ruleset.add_argument("--provenance-ready", action="store_true")

    control = subcommands.add_parser("control-check", help="Run the full GuardTower control flow.")
    control.add_argument("--repository", default=".")
    control.add_argument("--actor", default="agent")
    control.add_argument("--action", default="commit")
    control.add_argument("--branch", required=True)
    control.add_argument("--head", required=True)
    control.add_argument("--changed-path", action="append", default=[])
    control.add_argument("--scan-path", action="append", default=[])
    control.add_argument("--untrusted-text", action="append", default=[])
    control.add_argument("--passed-gate", action="append", default=[])
    control.add_argument("--isolated-branch", action="store_true")
    control.add_argument("--guard-lock-verified", action="store_true")
    control.add_argument("--ruleset-json")
    control.add_argument("--summary", action="store_true")

    demo = subcommands.add_parser("demo-fixture", help="Create a safe local GuardTower demo fixture.")
    demo.add_argument("--output", required=True)

    github = subcommands.add_parser("github-inspect", help="Inspect local GitHub repository metadata.")
    github.add_argument("--path", default=".")

    security = subcommands.add_parser("parse-security", help="Normalize security engine JSON output.")
    security.add_argument("--source", required=True, choices=("codeql", "sarif", "semgrep", "gitleaks", "osv", "scorecard"))
    security.add_argument("--input", required=True)

    risk = subcommands.add_parser("risk-assess", help="Prioritize GuardTower compliance and security risk.")
    risk.add_argument("--security-report", action="append", default=[])
    risk.add_argument("--compliance-report")

    isolate = subcommands.add_parser("draft-isolate", help="Create an ephemeral draft branch.")
    isolate.add_argument("--branch-prefix", default="draft/repo-ops")
    isolate.add_argument("--base-ref", default="HEAD")
    isolate.add_argument("--allow-base", action="append", default=["main", "master", "develop"])
    isolate.add_argument("--auto-stage", action="store_true")
    isolate.add_argument("--path", action="append", default=[])
    isolate.add_argument("--commit-message", default="Draft guarded repo-ops candidate")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo_root = Path(args.repo_root).resolve()
    gates = build_gates(args.gate, timeout_seconds=args.gate_timeout)
    guard = CommitGuard(GuardConfig(repo_root=repo_root, gates=gates))

    try:
        if args.command == "preflight":
            report = guard.preflight()
            print(report.to_json())
            return 0 if report.allowed else 2

        if args.command == "intercept":
            command_argv = tuple(part for part in args.argv if part != "--")
            decision = CommandPolicy(repo_root).decide(command_argv)
            print(json.dumps(decision.__dict__, indent=2, sort_keys=True))
            return 0 if decision.allowed else 2

        if args.command == "policy-check":
            decision = GuardTowerPolicyEngine().decide(
                RepoActionContext(
                    actor=args.actor,
                    action=args.action,
                    branch=args.branch,
                    head=args.head,
                    guard_lock_verified=args.guard_lock_verified,
                    gates_passed=args.gates_passed,
                    isolated_branch=args.isolated_branch,
                    secret_findings=args.secret_findings,
                    dependency_risk=args.dependency_risk,
                )
            )
            print(decision.to_json())
            return 0 if decision.allowed else 2

        if args.command == "secret-scan":
            report = SecretScanner().scan_files(tuple(Path(path) for path in args.path))
            print(report.to_json())
            return 0 if report.passed else 2

        if args.command == "ruleset-check":
            ruleset = Ruleset.from_file(Path(args.ruleset_json)) if args.ruleset_json else Ruleset()
            report = RulesetMirror(ruleset).validate(
                branch=args.branch,
                changed_paths=tuple(args.changed_path),
                passed_gates=tuple(args.passed_gate),
                isolated_branch=args.isolated_branch,
                secret_scan_passed=args.secret_scan_passed,
                provenance_ready=args.provenance_ready,
            )
            print(report.to_json())
            return 0 if report.passed else 2

        if args.command == "control-check":
            ruleset = Ruleset.from_file(Path(args.ruleset_json)) if args.ruleset_json else Ruleset()
            result = GuardTowerControl().run(
                ControlConfig(
                    repository=args.repository,
                    actor=args.actor,
                    action=args.action,
                    branch=args.branch,
                    head=args.head,
                    changed_paths=tuple(args.changed_path),
                    scan_paths=tuple(Path(path) for path in args.scan_path),
                    untrusted_texts=tuple(args.untrusted_text),
                    passed_gates=tuple(args.passed_gate),
                    isolated_branch=args.isolated_branch,
                    guard_lock_verified=args.guard_lock_verified,
                    ruleset=ruleset,
                )
            )
            print(json.dumps(result_summary(result) if args.summary else result.to_dict(), indent=2, sort_keys=True))
            return 0 if result.compliance.passed() else 2

        if args.command == "demo-fixture":
            result = create_demo_fixture(Path(args.output))
            print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
            return 0

        if args.command == "github-inspect":
            report = GitHubMetadataAdapter().inspect(Path(args.path))
            print(report.to_json())
            return 0 if report.passed else 2

        if args.command == "parse-security":
            report = SecurityOutputParser().parse_file(Path(args.input), source=args.source)
            print(report.to_json())
            return 0 if report.passed else 2

        if args.command == "risk-assess":
            findings: list[dict[str, object]] = []
            for report_path in args.security_report:
                payload = json.loads(Path(report_path).read_text(encoding="utf-8"))
                if isinstance(payload, dict) and isinstance(payload.get("findings"), list):
                    findings.extend(item for item in payload["findings"] if isinstance(item, dict))
            compliance_payload = None
            if args.compliance_report:
                loaded = json.loads(Path(args.compliance_report).read_text(encoding="utf-8"))
                compliance_payload = loaded if isinstance(loaded, dict) else None
            report = RiskIntelligenceEngine().assess(
                security_findings=tuple(findings),
                compliance_report=compliance_payload,
            )
            print(report.to_json())
            return 0 if report.passed else 2

        if args.command == "draft-isolate":
            config = DraftIsolationConfig(
                repo_root=repo_root,
                branch_prefix=args.branch_prefix,
                base_ref=args.base_ref,
                allowed_base_branches=tuple(args.allow_base),
                auto_stage=args.auto_stage,
                commit_message=args.commit_message,
            )
            result = PRDraftIsolation(guard, config).prepare(changed_paths=tuple(args.path))
            print(json.dumps({
                "base_ref": result.base_ref,
                "branch": result.branch,
                "committed": result.committed,
                "current_branch_before": result.current_branch_before,
                "elapsed_microseconds": result.elapsed_microseconds,
                "staged": result.staged,
            }, indent=2, sort_keys=True))
            return 0
    except (GuardError, IsolationError, TimeoutError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
