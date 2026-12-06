"""Shared standalone CLI routing. Default invocation retains Week 2 paths."""
import argparse
import ipaddress
import json
from pathlib import Path

LEGACY_LOGS = Path("data/processed/scenario-01-neris/zeek")
LEGACY_OUTPUT = Path("reports/week2/quy/generated")
LEGACY_HOST = "147.32.84.165"


def add_paths(parser, *, hosts=True):
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--scenario", default="S01")
    parser.add_argument("--zeek-dir", type=Path)
    parser.add_argument("--outdir", type=Path)
    if hosts:
        parser.add_argument("--source-ip", action="append", type=ipaddress.ip_address,
                            help="Repeat to select multiple originators")


def paths(parser, args, *, explicit_input=False):
    repo = args.repo.expanduser().resolve()
    config = repo / "configs/scenarios.json"
    scenarios = json.loads(config.read_text())["scenarios"] if config.is_file() else {}
    unknown_scenario = args.scenario not in scenarios and args.scenario != "S01"
    if (unknown_scenario and not explicit_input and args.zeek_dir is None
            and hasattr(args, "source_ip") and args.source_ip is None):
        parser.error(f"Unknown scenario {args.scenario}; provide explicit inputs")
    scenario = scenarios.get(args.scenario, {})
    logs = args.zeek_dir or scenario.get("zeek_dir")
    if not logs and args.scenario == "S01":
        logs = LEGACY_LOGS
    out = args.outdir or (LEGACY_OUTPUT if args.scenario == "S01" else
                          Path("reports/week3/quy/generated/standalone") / args.scenario)
    hosts = getattr(args, "source_ip", None) or scenario.get("infected") or (
        [LEGACY_HOST] if args.scenario == "S01" else [])
    return repo, repo / Path(logs).expanduser() if logs else None, repo / out.expanduser(), [str(h) for h in hosts]


def require_logs(parser, logs, hosts):
    if logs is None or not hosts:
        parser.error("Specify --zeek-dir and --source-ip or select a configured scenario")
