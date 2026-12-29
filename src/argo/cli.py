import argparse
import json
import os
import re
import sys
from pathlib import Path

from argo.advisories import load_mode
from argo.agent import import_sources, restore, run_agent
from argo.agent_findings import carried_findings, settled_findings
from argo.config import ConfigError, apply, resolve
from argo.contracts import Actions, Engagement, Scope
from argo.controller import run
from argo.evidence import read_state, redact, verify
from argo.formal_report import ReportGateError
from argo.formal_report import generate as generate_formal_report
from argo.mcp import MCPClient, default_profile, load_profile
from argo.providers import SETTINGS, load_settings, save_endpoint, save_role
from argo.scope import ScopeError, authorize, digest, load, normalize, save
from argo.services import DEFAULT_STATE, demo, doctor, run_path
from argo.tui import ArgoApp
from argo.workspace import local_run_directory


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(
        prog="argo", description="Review code, apply fixes and verify security findings"
    )
    parser.add_argument("--state-dir", type=Path, default=DEFAULT_STATE)
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("tui").add_argument("file", nargs="?", type=Path)
    commands.add_parser("doctor")
    models = commands.add_parser("models", help="Show or set inference endpoints and role profiles")
    models.add_argument("--settings", type=Path, default=SETTINGS, help="Model settings file (default: ~/.argo/models.json)")
    models.add_argument("--set-role", nargs=2, metavar=("ROLE", "PROFILE"), help="Point ROLE (coordinator, coder, reviewer or a specialist name) at an existing profile")
    models.add_argument("--add", metavar="NAME", help="Add or update an endpoint profile and make it the coordinator")
    models.add_argument("--url", metavar="URL", help="Endpoint base URL for --add")
    models.add_argument("--model", metavar="MODEL", help="Model ID for --add")
    models.add_argument("--protocol", choices=["ollama", "openai", "anthropic"], default="openai", help="Endpoint protocol for --add")
    models.add_argument("--credential", default="", help="Hush credential name for --add")
    models.add_argument("--context", type=int, metavar="TOKENS", help="Context window for --add, when the endpoint advertises none")
    models.add_argument("--max-tokens", dest="max_tokens", type=int, metavar="TOKENS", help="Output token cap for --add")
    commands.add_parser("runs")
    sub = commands.add_parser("agent", help="Run the agent in an offline Docker workspace")
    sub.add_argument("task")
    inputs = sub.add_mutually_exclusive_group()
    inputs.add_argument("--import", dest="source", type=Path, help="Copy sanitized project sources; originals stay outside the worker")
    inputs.add_argument("--continue", dest="previous", help="Continue the verified workspace of a saved run")
    inputs.add_argument("--project", type=Path, help="Mount this directory read/write (default: current directory)")
    inputs.add_argument("--isolated", action="store_true", help="Work in a local untracked workspace under .argo/<project>/<run> instead of mounting a project")
    sub.add_argument("--no-mcp", action="store_true")
    sub.add_argument("--skip-reviews", "--skip-local-reviews", dest="skip_reviews", action="store_true", help="Skip reviewer approval and specialist reviews for this run; retain all runtime test gates")
    sub.add_argument("--audit", action="store_true", help="Findings and report only; dedicated tests allowed, production source is read-only")
    sub.add_argument("--deadline", type=float, help="Task deadline in hours (default 0.5, the product budget); the run stops cleanly when it expires")
    sub.add_argument("--test-database", choices=["off", "mongodb"], default="off", help="Start a temporary database on isolated worker loopback")
    sub.add_argument("--intelligence", choices=["offline", "connected"], help="Override saved CVE intelligence mode for this task")
    sub.add_argument("--mcp-profile", type=Path)
    sub.add_argument(
        "--engagement",
        type=Path,
        help="Authorized engagement file; enables scoped web.request and web.crawl through its broker",
    )
    sub.add_argument("--max-steps", type=int, default=None, help="Explicit action cap (1-40); otherwise includes a bounded per-finding verification budget")
    sub.add_argument("--phase", choices=["all", "matrix", "scan", "verify"], default="all", help="One engagement block inside the 30-minute budget: matrix, scan (one origin), verify, or all")
    sub.add_argument("--origin", metavar="URL", help="Restrict this block to one authorized web origin (per-origin scan blocks)")
    sub.add_argument("--findings-from", dest="findings_from", metavar="RUN_ID", help="Continue the unresolved findings of a saved run in the same state directory (verify phase)")
    sub.add_argument("--findings-limit", dest="findings_limit", type=int, metavar="N", help="Verify at most N carried findings in this block; the rest stay pending for later blocks")
    sub.add_argument(
        "--nuclei-subset", dest="nuclei_subset", metavar="PATH",
        help="Limit Nuclei in this block to curated templates under a subdirectory such as http/exposures",
    )
    commands.add_parser("mcp-tools").add_argument("--profile", type=Path)
    init = commands.add_parser("init")
    init.add_argument("file", type=Path)
    init.add_argument("--id", required=True)
    init.add_argument("--repo", action="append", default=[])
    init.add_argument("--origin", action="append", default=[])
    init.add_argument(
        "--active-web",
        action="store_true",
        help="Enable bounded CORS and Git metadata checks after authorization",
    )
    init.add_argument("--purpose", default="Authorized security audit")
    approval = commands.add_parser("authorize", help="Record operator authorization of the displayed scope")
    approval.add_argument("file", type=Path)
    approval.add_argument("--operator", required=True)
    approval.add_argument("--reference", required=True)
    approval.add_argument("--hours", type=int, default=4)
    commands.add_parser("plan").add_argument("file", type=Path)
    for name in ("run", "retest", "demo"):
        sub = commands.add_parser(name)
        if name != "demo":
            sub.add_argument("file", type=Path)
            sub.add_argument("--cache", type=Path)
        if name == "retest":
            sub.add_argument("--previous", required=True)
        sub.add_argument("--no-model", action="store_true")
        sub.add_argument("--model", action="append", metavar="ROLE", help="Configured specialist role to run; repeatable")
        sub.add_argument(
            "--scanners",
            action="store_true",
            help="Run digest-pinned Semgrep and Gitleaks with Docker network disabled",
        )
    for name in ("status", "stop", "verify"):
        commands.add_parser(name).add_argument("run_id")
    report_parser = commands.add_parser(
        "report", help="Show a run's report paths, or generate a formal report with --format"
    )
    report_parser.add_argument("run_ids", nargs="+")
    report_parser.add_argument("--format", choices=["md", "pdf", "both"], help="Generate a formal report from the supplied run(s), in chronological order")
    report_parser.add_argument("--output-dir", type=Path, help="Where to write formal-report.md/.pdf (default: last run's directory)")
    report_parser.add_argument("--title", help="Formal report title")
    report_parser.add_argument(
        "--override-wording",
        metavar="REASON",
        help="Force the export past the wording and coverage gate, recording the reason in the report",
    )
    args = parser.parse_args()
    try:
        if args.command == "tui" or (args.command is None and sys.stdin.isatty()):
            ArgoApp(args.state_dir, getattr(args, "file", None)).run()
            return 0
        if args.command is None:
            parser.print_help()
            return 0
        if args.command == "doctor":
            apply(resolve())
            output = doctor()
        elif args.command == "models":
            if args.set_role:
                settings = save_role(args.set_role[0], args.set_role[1], args.settings)
            elif args.add:
                if not args.url or not args.model:
                    raise ValueError("--add requires --url and --model")
                settings = save_endpoint(args.add, args.url, args.model, args.settings, protocol=args.protocol, credential=args.credential, context_window=args.context, max_tokens=args.max_tokens)
            else:
                settings = load_settings(args.settings)
            output = {"settings": str(args.settings),
                      "coordinator": settings.roles.get("coordinator"),
                      "coder": settings.roles.get("coder"),
                      "reviewer": settings.roles.get("reviewer"),
                      "specialists": settings.specialists,
                      "profiles": [item.model_dump() for item in settings.profiles]}
        elif args.command == "agent":
            engagement = load(args.engagement) if args.engagement else None
            options = {
                "use_mcp": not args.no_mcp,
                "engagement": engagement,
                "profile": load_profile(args.mcp_profile) if args.mcp_profile else None,
                "max_steps": args.max_steps,
                "test_database": args.test_database,
                "skip_reviews": args.skip_reviews,
                "audit_only": args.audit,
                "task_deadline": int(args.deadline * 3600) if args.deadline else None,
                "intelligence_mode": args.intelligence or load_mode(args.state_dir.parent / "intelligence-settings.json"),
                "phase": args.phase,
                "origin_filter": args.origin,
                "verify_limit": args.findings_limit,
                "nuclei_subset": args.nuclei_subset,
                "on_progress": lambda event: print(json.dumps(event), file=sys.stderr, flush=True),
            }
            seed = import_sources(args.source) if args.source else (restore(run_path(args.state_dir, args.previous)) if args.previous else {})
            if args.isolated or (engagement is not None and not (args.project or args.source or args.previous)):
                root = args.state_dir if args.state_dir != DEFAULT_STATE else Path.cwd() / ".argo"
                label = engagement.id if engagement else Path.cwd().name
                state_root, run_id, project = local_run_directory(root, label)
            else:
                state_root, run_id = args.state_dir, None
                project = None if args.source or args.previous else (args.project or Path.cwd())
            if args.findings_from:
                options["carried_findings"] = carried_findings(
                    state_root, args.findings_from,
                    engagement.id if engagement is not None else None,
                )
                options["inherited_findings"] = settled_findings(
                    state_root, args.findings_from,
                    engagement.id if engagement is not None else None,
                )
            output = run_agent(args.task, state_root, seed=seed, project=project, run_id=run_id, **options)
        elif args.command == "mcp-tools":
            client = MCPClient(load_profile(args.profile) if args.profile else default_profile())
            output = {"server": client.profile.name, "tools": client.discover()}
        elif args.command == "runs":
            output = {
                "runs": [
                    read_state(path)
                    for path in sorted(args.state_dir.glob("*"))
                    if path.is_dir() and not path.is_symlink() and re.fullmatch(r"[a-f0-9]{32}", path.name)
                ]
            }
        elif args.command == "init":
            if args.file.exists():
                raise ValueError("Engagement file already exists")
            config = Engagement(
                id=args.id,
                purpose=args.purpose,
                scope=Scope(repositories=args.repo, web_origins=args.origin),
                actions=Actions(
                    local_audit=bool(args.repo), web_observe=bool(args.origin), web_validate=args.active_web
                ),
            )
            save(args.file, normalize(config))
            output = {
                "file": str(args.file),
                "status": "draft",
                "next": "Review with argo plan, then record authorization",
            }
        elif args.command in {"authorize", "plan"}:
            config = load(args.file)
            if args.command == "authorize":
                config = authorize(config, args.operator, args.reference, args.hours)
                save(args.file, config)
            output = {"scope_sha256": digest(config), "engagement": config.model_dump(), "target_requests": 0}
        elif args.command in {"run", "retest", "demo"}:
            settings = load_settings()
            available = settings.specialist_profiles
            unknown = [name for name in (args.model or []) if name not in available]
            if unknown:
                raise ValueError("Unknown specialist role: " + ", ".join(unknown) + ". Configure it with argo models --set-role NAME PROFILE")
            if args.no_model:
                profiles = []
            elif args.model:
                profiles = [available[name] for name in args.model]
            else:
                profiles = list(available.values())
            if not args.no_model and not profiles:
                raise ValueError("No specialist roles are configured; add one with argo models --set-role NAME PROFILE or pass --no-model")
            if args.command == "demo":
                output = demo(args.state_dir, profiles, args.scanners)
            else:
                previous = run_path(args.state_dir, args.previous) if args.command == "retest" else None
                output = run(load(args.file), args.state_dir, args.cache, profiles, args.scanners, previous)
        elif args.command == "report":
            paths = [run_path(args.state_dir, run_id) for run_id in args.run_ids]
            if args.format:
                formats = ("md", "pdf") if args.format == "both" else (args.format,)
                output = generate_formal_report(
                    paths,
                    args.output_dir or paths[-1],
                    formats=formats,
                    title=args.title,
                    override=args.override_wording,
                )
                output = {"run_ids": args.run_ids, **output}
            else:
                path = paths[0]
                output = {"report": str(path / "report.md"), "json": str(path / "report.json")}
        else:
            path = run_path(args.state_dir, args.run_id)
            if args.command == "status":
                output = read_state(path)
            elif args.command == "verify":
                output = verify(path)
            elif args.command == "stop":
                descriptor = os.open(path / "cancel", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
                os.close(descriptor)
                output = {"run_id": args.run_id, "status": "cancellation_requested"}
        print(json.dumps(output, indent=2))
        return 1 if output.get("status") in {"failed", "cancelled", "incomplete"} else 0
    except Exception as exc:
        message = (
            str(exc)
            if isinstance(exc, (FileNotFoundError, RuntimeError, ScopeError, ConfigError, ReportGateError))
            else type(exc).__name__
        )
        print(
            json.dumps(
                {
                    "error": redact(message),
                    "hint": "Check the engagement, service readiness, and argo plan output",
                }
            ),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
