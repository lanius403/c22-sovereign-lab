"""Isolated (-I safe) pure-stdlib CLI for c22-sovereign-lab.

Subcommands:
  - contract-hash: Print frozen schema version and gate_contract_sha256 digest.
  - run-lab:       Run isolated Mock Lawful-Access Gateway vs. Zero-Knowledge E2EE lab.
  - audit-local:   Run strictly read-only December 2026 PQ Lockdown posture audit.
  - draft-comment: Validate and render local authentic public-consultation Markdown.
  - verify-all:    Evaluate all 7 frozen validation gates (S1-S7).
"""

from __future__ import annotations

import argparse
import inspect
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from sovereign_lab import comment_helper, contracts, gates, posture_audit


def _emit_json(payload: Any, *, pretty: bool) -> None:
    if pretty:
        text = json.dumps(payload, indent=2, sort_keys=False, ensure_ascii=False)
    else:
        text = json.dumps(payload, separators=(",", ":"), sort_keys=False, ensure_ascii=False)
    sys.stdout.write(text + "\n")


def _cmd_contract_hash(args: argparse.Namespace, *, pretty: bool) -> int:
    digest = contracts.gate_contract_sha256()
    if args.raw:
        sys.stdout.write(digest + "\n")
        return 0
    _emit_json(
        {
            "schema_version": contracts.SCHEMA_VERSION,
            "gate_contract_sha256": digest,
        },
        pretty=pretty,
    )
    return 0


def _cmd_run_lab(args: argparse.Namespace, *, pretty: bool) -> int:
    try:
        from sovereign_lab.lab_runner import run_comparative_lab
    except ImportError as exc:
        _emit_json(
            {
                "schema_version": contracts.SCHEMA_VERSION,
                "verdict": "NO_GO",
                "error": f"LAB_RUNNER_UNAVAILABLE: {exc}",
            },
            pretty=pretty,
        )
        return 1

    sig = inspect.signature(run_comparative_lab)
    kwargs: dict[str, Any] = {}
    if "seed" in sig.parameters and args.seed is not None:
        kwargs["seed"] = args.seed
    if "num_users" in sig.parameters and args.users is not None:
        kwargs["num_users"] = args.users
    if "num_messages" in sig.parameters and args.messages is not None:
        kwargs["num_messages"] = args.messages
    if "bind_host" in sig.parameters and args.bind_host is not None:
        kwargs["bind_host"] = args.bind_host

    try:
        result = run_comparative_lab(**kwargs)
    except Exception as exc:
        _emit_json(
            {
                "schema_version": contracts.SCHEMA_VERSION,
                "verdict": "NO_GO",
                "error": f"{type(exc).__name__}: {exc}",
            },
            pretty=pretty,
        )
        return 2

    _emit_json(result, pretty=pretty)
    return 0 if result.get("verdict") == "GO" else 1


def _cmd_audit_local(args: argparse.Namespace, *, pretty: bool) -> int:
    if args.snapshot_json:
        snap_path = Path(args.snapshot_json)
        if not snap_path.is_file():
            _emit_json(
                {
                    "schema_version": contracts.SCHEMA_VERSION,
                    "verdict": "NO_GO",
                    "error": f"SNAPSHOT_NOT_FOUND: {snap_path}",
                },
                pretty=pretty,
            )
            return 2
        try:
            raw_data = json.loads(snap_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            _emit_json(
                {
                    "schema_version": contracts.SCHEMA_VERSION,
                    "verdict": "NO_GO",
                    "error": f"SNAPSHOT_PARSE_ERROR: {exc}",
                },
                pretty=pretty,
            )
            return 2
        if not isinstance(raw_data, dict):
            _emit_json(
                {
                    "schema_version": contracts.SCHEMA_VERSION,
                    "verdict": "NO_GO",
                    "error": f"SNAPSHOT_INVALID_TYPE: expected JSON object, got {type(raw_data).__name__}",
                },
                pretty=pretty,
            )
            return 2
        report = posture_audit.evaluate_posture_snapshot(raw_data)
    else:
        report = posture_audit.audit_local_host()

    _emit_json(report, pretty=pretty)
    if args.strict and report.get("verdict") != "GO":
        return 2
    return 0


def _cmd_draft_comment(args: argparse.Namespace, *, pretty: bool) -> int:
    if args.list_templates:
        _emit_json(comment_helper.list_reference_templates(), pretty=pretty)
        return 0

    body_text = ""
    if args.body is not None:
        body_text = args.body
    elif args.body_file is not None:
        if args.body_file == "-":
            body_text = sys.stdin.read()
        else:
            bpath = Path(args.body_file)
            if not bpath.is_file():
                _emit_json(
                    {
                        "schema_version": contracts.SCHEMA_VERSION,
                        "verdict": "NO_GO",
                        "error": f"BODY_FILE_NOT_FOUND: {bpath}",
                    },
                    pretty=pretty,
                )
                return 2
            body_text = bpath.read_text(encoding="utf-8")

    factors: list[str] | None = None
    if args.factors:
        factors = []
        for raw_item in args.factors:
            for part in raw_item.split(","):
                part = part.strip()
                if part:
                    factors.append(part)

    priors: list[str] = []
    for pfile in args.prior_file or []:
        ppath = Path(pfile)
        if not ppath.is_file():
            _emit_json(
                {
                    "schema_version": contracts.SCHEMA_VERSION,
                    "verdict": "NO_GO",
                    "error": f"PRIOR_FILE_NOT_FOUND: {ppath}",
                },
                pretty=pretty,
            )
            return 2
        priors.append(ppath.read_text(encoding="utf-8"))

    result = comment_helper.render_submission_markdown(
        author_name=args.author or "",
        role_context=args.role or "",
        body=body_text,
        statutory_factors=factors,
        target=args.target,
        prior_submissions=priors or None,
    )

    if args.out and result["verdict"] == "GO" and result.get("markdown"):
        out_path = Path(args.out).resolve()
        out_str = str(out_path)
        for token in contracts.FORBIDDEN_CUSTODY_TOKENS:
            if token.startswith("/") and token in out_str:
                _emit_json(
                    {
                        "schema_version": contracts.SCHEMA_VERSION,
                        "verdict": "NO_GO",
                        "error": f"CUSTODY_BOUNDARY_VIOLATION: refusing to write to {out_str}",
                    },
                    pretty=pretty,
                )
                return 2
        out_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with out_path.open("x", encoding="utf-8") as fh:
                fh.write(result["markdown"])
        except FileExistsError:
            _emit_json(
                {
                    "schema_version": contracts.SCHEMA_VERSION,
                    "verdict": "NO_GO",
                    "error": f"OUTPUT_FILE_EXISTS: refusing to overwrite existing file {out_path}",
                },
                pretty=pretty,
            )
            return 2
        result["written_to"] = str(out_path)

    _emit_json(result, pretty=pretty)
    return 0 if result["verdict"] == "GO" else 2


def _cmd_verify_all(args: argparse.Namespace, *, pretty: bool) -> int:
    result = gates.evaluate_all_gates(
        live_posture=bool(args.live_posture),
        brief_path=args.brief_path,
        repo_root=args.repo_root,
    )
    _emit_json(result, pretty=pretty)
    return 0 if result["verdict"] == "GO" else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sovereign-lab",
        description=(
            "C-22 Sovereign Lab — isolated own-hardware lawful-access vs. "
            "zero-knowledge E2EE lab, read-only December 2026 PQ posture auditor, "
            "anti-boilerplate comment helper, and S1-S7 validation gates."
        ),
    )
    parser.add_argument(
        "--pretty",
        dest="global_pretty",
        action="store_true",
        help="Format JSON output with 2-space indentation.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # 1. contract-hash
    p_hash = subparsers.add_parser(
        "contract-hash",
        help="Print frozen schema_version and gate_contract_sha256 digest.",
    )
    p_hash.add_argument("--raw", action="store_true", help="Print only the 64-hex digest.")
    p_hash.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    # 2. run-lab
    p_lab = subparsers.add_parser(
        "run-lab",
        help="Run isolated Mock Lawful-Access Gateway vs. Zero-Knowledge E2EE comparison.",
    )
    p_lab.add_argument("--seed", type=int, default=None, help="Deterministic synthetic workload seed.")
    p_lab.add_argument("--users", type=int, default=None, help="Synthetic user count (default 24).")
    p_lab.add_argument("--messages", type=int, default=None, help="Synthetic message count (default 120).")
    p_lab.add_argument(
        "--bind-host",
        default=None,
        help="Loopback bind host allowlist only (127.0.0.1 or ::1).",
    )
    p_lab.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    # 3. audit-local
    p_audit = subparsers.add_parser(
        "audit-local",
        help="Run strictly read-only December 2026 PQ Lockdown posture audit.",
    )
    p_audit.add_argument(
        "--snapshot-json",
        default=None,
        help="Optional path to a saved HostPostureSnapshot JSON file to evaluate read-only.",
    )
    p_audit.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero (2) when posture verdict is NO_GO.",
    )
    p_audit.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    # 4. draft-comment
    p_comment = subparsers.add_parser(
        "draft-comment",
        help="Locally validate and render an original, manual-only public consultation draft.",
    )
    p_comment.add_argument("--author", default="", help="Real individual author name.")
    p_comment.add_argument(
        "--role",
        default="",
        help="Personal/professional context (e.g., 'Canadian small-business operator and software engineer').",
    )
    p_comment.add_argument("--body", default=None, help="Original comment body (>= 60 words).")
    p_comment.add_argument(
        "--body-file",
        default=None,
        help="Path to file containing original comment body (or '-' for stdin).",
    )
    p_comment.add_argument(
        "--factors",
        action="append",
        default=None,
        help=(
            "Statutory GiC factors addressed (comma-separated or repeatable): "
            + ", ".join(contracts.STATUTORY_GIC_FACTORS)
        ),
    )
    p_comment.add_argument(
        "--target",
        default="gazette_part_1",
        help="Submission channel target ('gazette_part_1' or 'mp_letter').",
    )
    p_comment.add_argument(
        "--prior-file",
        action="append",
        default=None,
        help="Optional prior submission text file(s) to check against boilerplate duplication.",
    )
    p_comment.add_argument(
        "--list-templates",
        action="store_true",
        help="Display built-in non-submittable study outlines and exit.",
    )
    p_comment.add_argument(
        "--out",
        default=None,
        help="Optional output Markdown path (written only when verdict is GO).",
    )
    p_comment.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    # 5. verify-all
    p_verify = subparsers.add_parser(
        "verify-all",
        help="Evaluate all 7 frozen validation gates (S1-S7).",
    )
    p_verify.add_argument("--repo-root", default=None, help="Override repository root directory.")
    p_verify.add_argument("--brief-path", default=None, help="Override technical brief path for S5.")
    p_verify.add_argument(
        "--live-posture",
        action="store_true",
        help="Evaluate live local host posture for S4 instead of deterministic auditor self-check.",
    )
    p_verify.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    pretty = bool(getattr(args, "pretty", False) or getattr(args, "global_pretty", False))

    if args.command == "contract-hash":
        return _cmd_contract_hash(args, pretty=pretty)
    if args.command == "run-lab":
        return _cmd_run_lab(args, pretty=pretty)
    if args.command == "audit-local":
        return _cmd_audit_local(args, pretty=pretty)
    if args.command == "draft-comment":
        return _cmd_draft_comment(args, pretty=pretty)
    if args.command == "verify-all":
        return _cmd_verify_all(args, pretty=pretty)
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
