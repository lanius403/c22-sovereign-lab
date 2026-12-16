#!/usr/bin/env python3
"""Mechanical coherence gate (INV1-INV14) for c22-sovereign-lab.

100% pure Python 3.9+ standard library only. Verifies spec-to-code parity,
non-tautological frozen contract digest pinning, live planted-fault rejection
across every S1-S7 gate, pure-stdlib AST imports, `.gitignore` positive/negative
witnesses, custody/secret boundaries, staged-index pre-commit guard integrity,
comparative lab determinism, posture auditor invariants, anti-boilerplate comment
guards, and isolated `-I` CLI execution.
"""

from __future__ import annotations

import argparse
import ast
import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sovereign_lab import (  # noqa: E402
    comment_helper,
    contracts,
    gates,
    lab_runner,
    mock_gateway,
    posture_audit,
)


def _discover_stdlib_modules() -> frozenset[str]:
    names: set[str] = set(sys.builtin_module_names) | {"__future__"}
    if hasattr(sys, "stdlib_module_names"):
        names.update(getattr(sys, "stdlib_module_names"))
        return frozenset(names)
    paths = sysconfig.get_paths()
    for key in ("stdlib", "platstdlib"):
        raw_dir = paths.get(key)
        if not raw_dir:
            continue
        std_dir = Path(raw_dir)
        if not std_dir.is_dir():
            continue
        for entry in std_dir.iterdir():
            if entry.name in ("site-packages", "dist-packages", "__pycache__") or entry.name.startswith("."):
                continue
            if entry.name == "lib-dynload" and entry.is_dir():
                for dyn in entry.iterdir():
                    if not dyn.name.startswith("."):
                        names.add(dyn.name.split(".", 1)[0])
            elif entry.is_file():
                names.add(entry.stem.split(".", 1)[0])
            elif entry.is_dir():
                names.add(entry.name)
    return frozenset(names)


def _parse_build_frame_gate_rows(text: str) -> dict[str, tuple[str, str]]:
    """Parse §2 gate table rows from BUILD_FRAME.md into {gate_id: (gate_name, full_row)}."""
    rows: dict[str, tuple[str, str]] = {}
    row_re = re.compile(
        r"^\|\s*\*\*`(S\d+)`\*\*\s*\|\s*`(S\d+_[A-Z0-9_]+)`\s*\|(.+)$",
        re.MULTILINE,
    )
    for match in row_re.finditer(text):
        gate_id = match.group(1)
        gate_name = match.group(2)
        rows[gate_id] = (gate_name, match.group(0))
    return rows


def _check_inv1_gate_set_equality(repo_root: Path) -> tuple[bool, str]:
    frame_text = (repo_root / "BUILD_FRAME.md").read_text(encoding="utf-8")
    frame_rows = _parse_build_frame_gate_rows(frame_text)

    contract_pairs = list(contracts.GATE_DEFINITIONS)
    contract_map = {gid: gname for gid, gname in contract_pairs}
    frame_map = {gid: pair[0] for gid, pair in frame_rows.items()}

    if contract_map != frame_map:
        return False, f"Gate mismatch contracts={contract_map} vs BUILD_FRAME={frame_map}"

    baseline = gates.evaluate_all_gates(repo_root=repo_root)
    eval_names = list(baseline.get("gates", {}).keys())
    expected_names = [gname for _, gname in contract_pairs]
    if eval_names != expected_names:
        return False, f"evaluate_all_gates keys {eval_names} != {expected_names}"
    if baseline.get("verdict") != "GO" or baseline.get("passed_count") != len(expected_names):
        return (
            False,
            f"Baseline S1-S7 verdict was {baseline.get('verdict')} (fails={baseline.get('fails')})",
        )
    return True, f"All {len(expected_names)} S1-S7 gates match across contracts, BUILD_FRAME.md, and evaluator (baseline GO)."


def _check_inv2_threshold_parity(repo_root: Path) -> tuple[bool, str]:
    frame_text = (repo_root / "BUILD_FRAME.md").read_text(encoding="utf-8")
    rows = _parse_build_frame_gate_rows(frame_text)

    expected_tokens_by_gate: dict[str, list[str]] = {
        "S1": [
            f"LOCAL_LAB_ONLY == {contracts.LOCAL_LAB_ONLY}",
            f"EXTERNAL_TARGETS_ALLOWED == {contracts.EXTERNAL_TARGETS_ALLOWED}",
            f"DESTRUCTIVE_HOST_CHANGES_ALLOWED == {contracts.DESTRUCTIVE_HOST_CHANGES_ALLOWED}",
            contracts.LOOPBACK_BIND_HOSTS[0],
            contracts.LOOPBACK_BIND_HOSTS[1],
            "LAB_BOUNDARY_VIOLATION",
        ],
        "S2": [
            f"METADATA_RETENTION_DAYS == {contracts.METADATA_RETENTION_DAYS}",
            f"`{contracts.DEFAULT_SIM_USERS}`",
            f"`{contracts.DEFAULT_SIM_MESSAGES}`",
            "blast_radius_ratio == 1.0",
            "drift_undetected == True",
            "residual_exfil_events > 0",
            "silent_read_possible == True",
        ],
        "S3": [
            f"PEDAGOGICAL_LAB_CIPHER_ONLY == {contracts.PEDAGOGICAL_LAB_CIPHER_ONLY}",
            f"SEALED_ENVELOPE_PAD_BYTES == {contracts.SEALED_ENVELOPE_PAD_BYTES}",
            "plaintext_recovered_bytes == 0",
            "TAMPER_REJECTED",
            "sender_exposed == False",
        ],
        "S4": [
            contracts.PREFERRED_PQ_SSH_KEX[0],
            contracts.LEGACY_CLASSICAL_SSH_KEX_PREFIXES[0],
            "PasswordAuthentication no",
            "Tailnet Lock",
            "age",
            "restic",
        ],
        "S5": [
            *contracts.STATUTORY_GIC_FACTORS,
            "Salt Typhoon",
            "ITSM.40.001",
            "Keys Under Doormats",
            "Bugs in Our Pockets",
        ],
        "S6": [
            f"AUTOMATED_SUBMISSIONS_ALLOWED == {contracts.AUTOMATED_SUBMISSIONS_ALLOWED}",
            f">= {contracts.COMMENT_MIN_ORIGINAL_WORDS}",
            f"<= {contracts.COMMENT_MAX_BOILERPLATE_SIMILARITY}",
        ],
        "S7": [
            ".pem",
            ".key",
            ".age",
            ".pcap",
            ".sqlite",
            "dependencies = []",
            ">=3.9",
        ],
    }

    missing: list[str] = []
    for gid, tokens in expected_tokens_by_gate.items():
        if gid not in rows:
            missing.append(f"{gid}:row_missing")
            continue
        row_text = rows[gid][1]
        for tok in tokens:
            if tok not in row_text:
                missing.append(f"{gid}:{tok}")
    if missing:
        return False, f"Row-scoped threshold parity drift in BUILD_FRAME.md: {missing}"
    return True, "All S1-S7 BUILD_FRAME.md rows match frozen contracts.py thresholds verbatim."


def _check_inv3_contract_digest_pin(repo_root: Path) -> tuple[bool, str]:
    computed = contracts.gate_contract_sha256()
    if not re.fullmatch(r"[0-9a-f]{64}", computed):
        return False, f"Invalid contract digest format: {computed!r}"

    frame_text = (repo_root / "BUILD_FRAME.md").read_text(encoding="utf-8")
    frame_match = re.search(
        r"gate_contract_sha256`?\):?\*\*[:\s]*`([0-9a-f]{64})`",
        frame_text,
    )
    if not frame_match:
        return False, "Could not locate pinned gate_contract_sha256 in BUILD_FRAME.md"
    pinned_frame = frame_match.group(1)
    if pinned_frame != computed:
        return False, f"BUILD_FRAME.md pin {pinned_frame} != computed {computed}"

    brief_path = repo_root / gates.DEFAULT_BRIEF_RELPATH
    brief_text = brief_path.read_text(encoding="utf-8")
    brief_match = re.search(r"gate_contract_sha256\s*=\s*([0-9a-f]{64})", brief_text)
    if not brief_match:
        return False, "Could not locate pinned gate_contract_sha256 in Gazette technical brief"
    if brief_match.group(1) != computed:
        return False, f"Technical brief pin {brief_match.group(1)} != computed {computed}"

    return True, f"Non-tautological contract digest pin verified: {computed}"


def _check_inv4_live_planted_faults(repo_root: Path) -> tuple[bool, str]:
    clean_lab = lab_runner.run_comparative_lab()
    failures: list[str] = []

    # S1 planted fault: non-loopback bind host 0.0.0.0
    r_s1 = gates.check_s1_lab_isolation(bind_hosts=["0.0.0.0"])
    if r_s1["verdict"] != "NO_GO":
        failures.append("S1_LAB_ISOLATION failed to reject 0.0.0.0")

    # S2 planted fault: zero blast radius / suppressed failure proof
    bad_s2 = copy.deepcopy(clean_lab)
    bad_s2["gateway_results"]["centralized_blast_radius"]["blast_radius_ratio"] = 0.0
    bad_s2["gateway_results"]["centralized_blast_radius"]["demonstrated"] = False
    r_s2 = gates.check_s2_gateway_failure_proof(lab_result=bad_s2)
    if r_s2["verdict"] != "NO_GO":
        failures.append("S2_GATEWAY_FAILURE_PROOF failed to reject suppressed blast_radius_ratio")

    # S3 planted fault: server plaintext recovery leak > 0
    bad_s3 = copy.deepcopy(clean_lab)
    bad_s3["zk_e2ee_results"]["plaintext_recovered_bytes"] = 32
    r_s3 = gates.check_s3_zk_e2ee_proof(lab_result=bad_s3)
    if r_s3["verdict"] != "NO_GO":
        failures.append("S3_ZERO_KNOWLEDGE_E2EE_PROOF failed to reject plaintext leak")

    # S4 planted fault: classical SSH KEX first
    bad_s4 = posture_audit.reference_hardened_snapshot()
    bad_s4["ssh_kex_algorithms"] = ["ecdh-sha2-nistp256", contracts.PREFERRED_PQ_SSH_KEX[0]]
    r_s4 = gates.check_s4_pq_lockdown_posture(snapshot=bad_s4)
    if r_s4["verdict"] != "NO_GO":
        failures.append("S4_PQ_LOCKDOWN_POSTURE failed to reject classical-first SSH KEX")

    # S5 planted fault: brief missing statutory factors and balanced sources
    r_s5 = gates.check_s5_threat_model_grounding(
        brief_text="# Short Unbalanced Draft\n\nNo factors, no sources, no limitations.\n"
    )
    if r_s5["verdict"] != "NO_GO":
        failures.append("S5_THREAT_MODEL_GROUNDING failed to reject incomplete brief")

    # S6 planted fault: copied boilerplate template
    r_s6 = gates.check_s6_authentic_comment_guard(
        sample_comment={
            "author_name": "Jordan Lee",
            "role_context": "Independent Canadian network engineer",
            "body": comment_helper.BUILT_IN_REFERENCE_TEMPLATES["technical_feasibility"],
        }
    )
    if r_s6["verdict"] != "NO_GO":
        failures.append("S6_AUTHENTIC_COMMENT_GUARD failed to reject boilerplate copy")

    # S7 planted fault: forbidden .key file and custody token in staged entries
    probe_tok = ("tl" + "pub:") + "deadbeef"
    r_s7 = gates.check_s7_custody_and_git_boundary(
        staged_entries=[
            ("leaked_node.key", b"dummy"),
            ("docs/leaked_note.md", f"do not leak {probe_tok}".encode("utf-8")),
        ],
        repo_root=repo_root,
    )
    if r_s7["verdict"] != "NO_GO":
        failures.append("S7_CUSTODY_AND_GIT_BOUNDARY failed to reject .key / custody token leak")

    if failures:
        return False, "; ".join(failures)
    return True, "All 7 gates (S1-S7) proved fail-closed NO_GO against live planted faults."


def _check_inv5_test_gate_coverage(repo_root: Path) -> tuple[bool, str]:
    test_path = repo_root / "tests" / "test_planted_faults.py"
    if not test_path.is_file():
        return False, f"Missing planted-fault test file: {test_path}"
    content = test_path.read_text(encoding="utf-8")
    tree = ast.parse(content, filename=str(test_path))

    covered_gates: set[str] = set()
    gates_with_nogo: set[str] = set()
    expected_full_names = {full_name for _, full_name in contracts.GATE_DEFINITIONS}

    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
            str_literals = {
                sub.value
                for sub in ast.walk(node)
                if isinstance(sub, ast.Constant) and isinstance(sub.value, str)
            }
            matched = str_literals & expected_full_names
            if matched:
                covered_gates.update(matched)
                if "NO_GO" in str_literals:
                    gates_with_nogo.update(matched)

    missing_names = sorted(expected_full_names - covered_gates)
    missing_nogo = sorted(expected_full_names - gates_with_nogo)
    if missing_names or missing_nogo:
        return (
            False,
            f"tests/test_planted_faults.py AST coverage gap: missing_gates={missing_names}, missing_NO_GO={missing_nogo}",
        )
    return True, "tests/test_planted_faults.py test functions explicitly assert NO_GO across all 7 S1-S7 gates."


def _check_inv6_pure_stdlib_ast(repo_root: Path) -> tuple[bool, str]:
    stdlib_mods = _discover_stdlib_modules()
    pkg_dir = repo_root / "sovereign_lab"
    py_files = sorted(p for p in pkg_dir.rglob("*.py") if "__pycache__" not in p.parts)
    if not py_files:
        return False, "No Python files found in sovereign_lab/"

    violations: list[str] = []
    for py_file in py_files:
        rel = py_file.relative_to(repo_root)
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(rel))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top != "sovereign_lab" and top not in stdlib_mods:
                        violations.append(f"{rel}:{node.lineno}:{alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    continue
                if node.module:
                    top = node.module.split(".", 1)[0]
                    if top != "sovereign_lab" and top not in stdlib_mods:
                        violations.append(f"{rel}:{node.lineno}:{node.module}")
    if violations:
        return False, f"Non-stdlib imports detected: {violations}"
    return True, f"Pure Python >=3.9 stdlib verified via AST across {len(py_files)} sovereign_lab/*.py modules."


def _check_inv7_pyproject_zero_deps(repo_root: Path) -> tuple[bool, str]:
    pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    sections: dict[str, dict[str, str]] = {}
    current_section = ""
    for raw_line in pyproject.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            current_section = line[1:-1].strip()
            sections.setdefault(current_section, {})
            continue
        if "=" in line and current_section:
            k, v = line.split("=", 1)
            sections[current_section][k.strip()] = v.strip()

    proj = sections.get("project", {})
    if proj.get("dependencies") != "[]":
        return False, f"pyproject.toml [project].dependencies must be [] (got {proj.get('dependencies')!r})"
    if proj.get("requires-python") != '">=3.9"':
        return False, f'pyproject.toml [project].requires-python must be ">=3.9" (got {proj.get("requires-python")!r})'
    return True, 'pyproject.toml [project] declares `requires-python = ">=3.9"` and `dependencies = []`.'


def _check_inv8_gitignore_witnesses(repo_root: Path) -> tuple[bool, str]:
    gitignore_src = repo_root / ".gitignore"
    if not gitignore_src.is_file():
        return False, ".gitignore missing"

    must_ignore = [
        ".env",
        "id_ed25519",
        "node.key",
        "backup.age",
        "capture.pcap",
        "store.sqlite",
        "manual.pdf",
        "secrets/token.txt",
        "vaults/pq.bin",
        "host_dumps/workstation.json",
        "live_audits/server.json",
        "private_maps/net.json",
    ]
    must_allow = [
        "sovereign_lab/contracts.py",
        "bin/sovereign-lab.py",
        "docs/C22_TECHNICAL_THREAT_MODEL_AND_GAZETTE_BRIEF.md",
        "pipeline/check_coherence.py",
        "tests/test_planted_faults.py",
    ]

    with tempfile.TemporaryDirectory(prefix="sovereign-lab-gi-") as td:
        td_path = Path(td)
        subprocess.run(["git", "init", "-q"], cwd=td_path, check=True)
        shutil.copy2(gitignore_src, td_path / ".gitignore")

        bad_unignored: list[str] = []
        for rel in must_ignore:
            proc = subprocess.run(
                ["git", "check-ignore", "-q", rel],
                cwd=td_path,
                check=False,
            )
            if proc.returncode != 0:
                bad_unignored.append(rel)

        bad_ignored: list[str] = []
        for rel in must_allow:
            proc = subprocess.run(
                ["git", "check-ignore", "-q", rel],
                cwd=td_path,
                check=False,
            )
            if proc.returncode == 0:
                bad_ignored.append(rel)

    if bad_unignored or bad_ignored:
        return (
            False,
            f".gitignore witness failed: unignored_forbidden={bad_unignored}, wrongly_ignored={bad_ignored}",
        )
    return True, f".gitignore verified in isolated git repo ({len(must_ignore)} ignored, {len(must_allow)} allowed)."


def _check_inv9_repo_custody_scan(repo_root: Path) -> tuple[bool, str]:
    receipt = gates.check_s7_custody_and_git_boundary(repo_root=repo_root)
    if receipt["verdict"] != "GO":
        return False, f"S7 repository scan failed: {receipt['reasons']}"
    return (
        True,
        f"S7 repository custody/magic/token scan clean ({receipt['details']['entries_scanned']} entries).",
    )


def _check_inv10_precommit_guard(repo_root: Path, git_root: Path | None) -> tuple[bool, str]:
    hook_src = repo_root / "pipeline" / "git-hooks" / "pre-commit"
    installer = repo_root / "pipeline" / "install_hooks.sh"
    if not hook_src.is_file() or not installer.is_file():
        return False, "Missing pipeline/git-hooks/pre-commit or pipeline/install_hooks.sh"

    for script in (hook_src, installer):
        proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            return False, f"bash -n failed for {script.name}: {proc.stderr.strip()}"

    hook_text = hook_src.read_text(encoding="utf-8")
    required_markers = [
        "checkout-index",
        "check_coherence.py",
        "pytest",
        "--basetemp",
        "LIVE_SECRET_PATTERNS",
        "FORBIDDEN_TOKENS",
    ]
    missing = [m for m in required_markers if m not in hook_text]
    if missing:
        return False, f"pre-commit guard missing required markers: {missing}"

    if git_root is not None:
        installed_proc = subprocess.run(
            ["git", "-C", str(git_root), "rev-parse", "--git-path", "hooks/pre-commit"],
            capture_output=True,
            text=True,
            check=False,
        )
        if installed_proc.returncode != 0:
            return False, f"Unable to resolve hooks/pre-commit in git_root={git_root}: {installed_proc.stderr.strip()}"
        installed_rel = installed_proc.stdout.strip()
        installed_path = Path(installed_rel)
        if not installed_path.is_absolute():
            installed_path = git_root / installed_path
        if installed_path.is_symlink():
            return False, f"Installed hook {installed_path} must not be a symlink"
        if not installed_path.is_file():
            return (
                False,
                f"Required pre-commit guard is NOT installed at {installed_path}; run `bash pipeline/install_hooks.sh`",
            )
        if not os.access(installed_path, os.X_OK):
            return False, f"Installed hook {installed_path} is not executable"
        if installed_path.read_bytes() != hook_src.read_bytes():
            return False, f"Installed hook {installed_path} differs from pipeline/git-hooks/pre-commit"

    return True, "Staged-index pre-commit guard is installed, executable, byte-identical, and syntax-verified."


def _check_inv11_lab_determinism_and_isolation() -> tuple[bool, str]:
    blocked = False
    try:
        mock_gateway.validate_loopback_bind("0.0.0.0")
    except mock_gateway.LabBoundaryError as exc:
        blocked = exc.error_code == "LAB_BOUNDARY_VIOLATION"
    if not blocked:
        return False, "validate_loopback_bind('0.0.0.0') did not raise LabBoundaryError"

    run_a = lab_runner.run_comparative_lab()
    run_b = lab_runner.run_comparative_lab()
    if run_a != run_b:
        return False, "run_comparative_lab() is not deterministic across back-to-back runs"
    if run_a.get("verdict") != "GO":
        return False, f"run_comparative_lab() verdict was {run_a.get('verdict')}"
    gw = run_a["gateway_results"]
    zk = run_a["zk_e2ee_results"]
    if gw["centralized_blast_radius"]["blast_radius_ratio"] != 1.0:
        return False, "Gateway blast_radius_ratio != 1.0"
    if (
        zk["plaintext_recovered_bytes"] != 0
        or zk["sender_exposed"] is not False
        or zk["tamper_rejected"] is not True
        or zk["roundtrip_verified_messages"] != zk["total_messages"]
        or not zk["tamper_probes"].get("ephemeral_pub_1byte_tamper_rejected")
    ):
        return False, "ZK-E2EE isolation/roundtrip/tamper invariants failed"
    return (
        True,
        f"Comparative lab deterministic (workload_sha256={run_a['workload']['workload_sha256'][:16]}...) and loopback-isolated.",
    )


def _check_inv12_posture_auditor_invariants() -> tuple[bool, str]:
    if contracts.DESTRUCTIVE_HOST_CHANGES_ALLOWED is not False:
        return False, "DESTRUCTIVE_HOST_CHANGES_ALLOWED must be False"
    receipt = gates.check_s4_pq_lockdown_posture()
    if receipt["verdict"] != "GO":
        return False, f"S4 posture self-check failed: {receipt['reasons']}"
    details = receipt["details"]
    if not (
        details.get("classical_kex_fault_caught")
        and details.get("tailnet_lock_fault_caught")
        and details.get("secret_redaction_verified")
    ):
        return False, f"S4 posture self-check missing fault/redaction proof: {details}"
    return True, f"PQ posture auditor verified ({details['reference_passed_count']}/{details['total_checks']} hardened checks + fault/redaction proofs)."


def _check_inv13_authentic_comment_guard() -> tuple[bool, str]:
    if contracts.AUTOMATED_SUBMISSIONS_ALLOWED is not False:
        return False, "AUTOMATED_SUBMISSIONS_ALLOWED must be False"
    receipt = gates.check_s6_authentic_comment_guard()
    if receipt["verdict"] != "GO":
        return False, f"S6 comment guard self-check failed: {receipt['reasons']}"
    return True, "Authentic comment guard verified (manual-only, >=60 words, <=0.45 similarity, bot/boilerplate rejected)."


def _check_inv14_isolated_cli_smoke(repo_root: Path) -> tuple[bool, str]:
    cli_bin = repo_root / "bin" / "sovereign-lab.py"
    if not cli_bin.is_file():
        return False, f"Missing CLI binary: {cli_bin}"

    p_hash = subprocess.run(
        [sys.executable, "-I", str(cli_bin), "contract-hash", "--raw"],
        capture_output=True,
        text=True,
        check=False,
    )
    if p_hash.returncode != 0 or p_hash.stdout.strip() != contracts.gate_contract_sha256():
        return False, f"CLI -I contract-hash failed: rc={p_hash.returncode}, out={p_hash.stdout!r}, err={p_hash.stderr!r}"

    p_verify = subprocess.run(
        [sys.executable, "-I", str(cli_bin), "verify-all", "--repo-root", str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    if p_verify.returncode != 0:
        return False, f"CLI -I verify-all failed: rc={p_verify.returncode}, err={p_verify.stderr!r}"
    v_data = json.loads(p_verify.stdout)
    if v_data.get("verdict") != "GO" or v_data.get("passed_count") != len(contracts.GATE_DEFINITIONS):
        return False, f"CLI -I verify-all unexpected payload: {v_data.get('verdict')} fails={v_data.get('fails')}"

    p_lab = subprocess.run(
        [sys.executable, "-I", str(cli_bin), "run-lab"],
        capture_output=True,
        text=True,
        check=False,
    )
    if p_lab.returncode != 0:
        return False, f"CLI -I run-lab failed: rc={p_lab.returncode}"
    l_data = json.loads(p_lab.stdout)
    if l_data.get("verdict") != "GO":
        return False, f"CLI -I run-lab verdict={l_data.get('verdict')}"

    return True, "Isolated `python3 -I bin/sovereign-lab.py` smoke passed (contract-hash, verify-all, run-lab)."


def run_all_invariants(repo_root: Path, git_root: Path | None = None) -> dict[str, Any]:
    checks: list[tuple[str, str, tuple[bool, str]]] = [
        ("INV1", "Bidirectional S1-S7 gate-set equality", _check_inv1_gate_set_equality(repo_root)),
        ("INV2", "Row-scoped BUILD_FRAME.md threshold parity", _check_inv2_threshold_parity(repo_root)),
        ("INV3", "Non-tautological contract digest pin", _check_inv3_contract_digest_pin(repo_root)),
        ("INV4", "Live planted-fault rejection across S1-S7", _check_inv4_live_planted_faults(repo_root)),
        ("INV5", "Explicit full gate-name coverage in tests", _check_inv5_test_gate_coverage(repo_root)),
        ("INV6", "Pure-stdlib recursive AST import audit", _check_inv6_pure_stdlib_ast(repo_root)),
        ("INV7", "Zero-dependency pyproject.toml contract", _check_inv7_pyproject_zero_deps(repo_root)),
        ("INV8", "Isolated .gitignore positive & negative witnesses", _check_inv8_gitignore_witnesses(repo_root)),
        ("INV9", "Full repo-tree custody, magic-byte & token scan", _check_inv9_repo_custody_scan(repo_root)),
        ("INV10", "Staged-index pre-commit guard & installer integrity", _check_inv10_precommit_guard(repo_root, git_root)),
        ("INV11", "Loopback isolation & comparative lab determinism", _check_inv11_lab_determinism_and_isolation()),
        ("INV12", "PQ lockdown posture auditor & redaction invariants", _check_inv12_posture_auditor_invariants()),
        ("INV13", "Authentic public-comment anti-boilerplate guard", _check_inv13_authentic_comment_guard()),
        ("INV14", "Isolated python3 -I CLI smoke suite", _check_inv14_isolated_cli_smoke(repo_root)),
    ]

    results = []
    fails = []
    for inv_id, title, (ok, detail) in checks:
        results.append({"id": inv_id, "title": title, "passed": ok, "detail": detail})
        if not ok:
            fails.append(inv_id)

    return {
        "schema_version": contracts.SCHEMA_VERSION,
        "gate_contract_sha256": contracts.gate_contract_sha256(),
        "status": "COHERENT" if not fails else "INCOHERENT",
        "passed_count": len(checks) - len(fails),
        "total_invariants": len(checks),
        "fails": fails,
        "invariants": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mechanical coherence gate for c22-sovereign-lab.")
    parser.add_argument("--git-root", default=None, help="Optional git repository root for hook parity check.")
    parser.add_argument("--json", action="store_true", help="Emit full machine-readable JSON receipt.")
    args = parser.parse_args(argv)

    git_root = Path(args.git_root).resolve() if args.git_root else (REPO_ROOT if (REPO_ROOT / ".git").exists() else None)
    report = run_all_invariants(REPO_ROOT, git_root=git_root)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for item in report["invariants"]:
            mark = "PASS" if item["passed"] else "FAIL"
            print(f"[{mark}] {item['id']} ({item['title']}): {item['detail']}")
        print(
            f"\nCOHERENCE RESULT: {report['status']} "
            f"({report['passed_count']}/{report['total_invariants']} invariants passing) "
            f"contract={report['gate_contract_sha256'][:16]}..."
        )
    return 0 if report["status"] == "COHERENT" else 1


if __name__ == "__main__":
    raise SystemExit(main())
