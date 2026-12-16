"""Planted-fault verification across all 7 frozen gates (S1-S7) and isolated -I CLI tests."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import re
import subprocess
import sys

import pytest

from sovereign_lab import comment_helper, contracts, gates, lab_runner, posture_audit

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_baseline_all_seven_gates_go() -> None:
    receipt = gates.evaluate_all_gates(repo_root=REPO_ROOT)
    assert receipt["verdict"] == "GO"
    assert receipt["passed_count"] == 7
    assert receipt["total_gates"] == 7
    assert receipt["fails"] == []
    assert receipt["gate_contract_sha256"] == contracts.gate_contract_sha256()


def test_planted_fault_s1_lab_isolation() -> None:
    r_host = gates.check_s1_lab_isolation(bind_hosts=["0.0.0.0"])
    assert r_host["gate_name"] == "S1_LAB_ISOLATION"
    assert r_host["verdict"] == "NO_GO"
    assert any("LAB_BOUNDARY_VIOLATION" in reason for reason in r_host["reasons"])

    r_ext = gates.check_s1_lab_isolation(external_targets_allowed=True)
    assert r_ext["gate_name"] == "S1_LAB_ISOLATION"
    assert r_ext["verdict"] == "NO_GO"


def test_planted_fault_s2_gateway_failure_proof() -> None:
    lab = lab_runner.run_comparative_lab()

    bad_blast = copy.deepcopy(lab)
    bad_blast["gateway_results"]["centralized_blast_radius"]["blast_radius_ratio"] = 0.05
    r1 = gates.check_s2_gateway_failure_proof(lab_result=bad_blast)
    assert r1["gate_name"] == "S2_GATEWAY_FAILURE_PROOF"
    assert r1["verdict"] == "NO_GO"

    bad_drift = copy.deepcopy(lab)
    bad_drift["gateway_results"]["software_config_drift"]["drift_undetected"] = False
    r2 = gates.check_s2_gateway_failure_proof(lab_result=bad_drift)
    assert r2["gate_name"] == "S2_GATEWAY_FAILURE_PROOF"
    assert r2["verdict"] == "NO_GO"

    bad_exfil = copy.deepcopy(lab)
    bad_exfil["gateway_results"]["no_off_switch_persistence"]["residual_exfil_events"] = 0
    r3 = gates.check_s2_gateway_failure_proof(lab_result=bad_exfil)
    assert r3["gate_name"] == "S2_GATEWAY_FAILURE_PROOF"
    assert r3["verdict"] == "NO_GO"

    bad_audit = copy.deepcopy(lab)
    bad_audit["gateway_results"]["audit_visibility_gap"]["silent_read_possible"] = False
    r4 = gates.check_s2_gateway_failure_proof(lab_result=bad_audit)
    assert r4["gate_name"] == "S2_GATEWAY_FAILURE_PROOF"
    assert r4["verdict"] == "NO_GO"


def test_planted_fault_s3_zero_knowledge_e2ee_proof() -> None:
    lab = lab_runner.run_comparative_lab()

    leaked = copy.deepcopy(lab)
    leaked["zk_e2ee_results"]["plaintext_recovered_bytes"] = 64
    r1 = gates.check_s3_zk_e2ee_proof(lab_result=leaked)
    assert r1["gate_name"] == "S3_ZERO_KNOWLEDGE_E2EE_PROOF"
    assert r1["verdict"] == "NO_GO"

    unrejected = copy.deepcopy(lab)
    unrejected["zk_e2ee_results"]["tamper_rejected"] = False
    unrejected["zk_e2ee_results"]["tamper_probes"]["tamper_error_code"] = "ACCEPTED"
    r2 = gates.check_s3_zk_e2ee_proof(lab_result=unrejected)
    assert r2["gate_name"] == "S3_ZERO_KNOWLEDGE_E2EE_PROOF"
    assert r2["verdict"] == "NO_GO"

    exposed_sender = copy.deepcopy(lab)
    exposed_sender["zk_e2ee_results"]["sender_exposed"] = True
    r3 = gates.check_s3_zk_e2ee_proof(lab_result=exposed_sender)
    assert r3["gate_name"] == "S3_ZERO_KNOWLEDGE_E2EE_PROOF"
    assert r3["verdict"] == "NO_GO"

    broken_decrypt = copy.deepcopy(lab)
    broken_decrypt["zk_e2ee_results"]["roundtrip_verified_messages"] = 10
    r4 = gates.check_s3_zk_e2ee_proof(lab_result=broken_decrypt)
    assert r4["gate_name"] == "S3_ZERO_KNOWLEDGE_E2EE_PROOF"
    assert r4["verdict"] == "NO_GO"


def test_planted_fault_s4_pq_lockdown_posture() -> None:
    bad_kex = posture_audit.reference_hardened_snapshot()
    bad_kex["ssh_kex_algorithms"] = ["ecdh-sha2-nistp256", contracts.PREFERRED_PQ_SSH_KEX[0]]
    r1 = gates.check_s4_pq_lockdown_posture(snapshot=bad_kex)
    assert r1["gate_name"] == "S4_PQ_LOCKDOWN_POSTURE"
    assert r1["verdict"] == "NO_GO"
    assert "ssh_pq_kex_first" in r1["details"]["failed_checks"]

    bad_tl = posture_audit.reference_hardened_snapshot()
    bad_tl["tailnet_lock_enabled"] = False
    r2 = gates.check_s4_pq_lockdown_posture(snapshot=bad_tl)
    assert r2["gate_name"] == "S4_PQ_LOCKDOWN_POSTURE"
    assert r2["verdict"] == "NO_GO"
    assert "tailnet_lock_enabled" in r2["details"]["failed_checks"]


def test_planted_fault_s5_threat_model_grounding() -> None:
    full_brief = (REPO_ROOT / gates.DEFAULT_BRIEF_RELPATH).read_text(encoding="utf-8")
    r_ok = gates.check_s5_threat_model_grounding(brief_text=full_brief)
    assert r_ok["gate_name"] == "S5_THREAT_MODEL_GROUNDING"
    assert r_ok["verdict"] == "GO"

    # Strip all privacy impact references
    broken = re.sub(r"privacy[\s_-]+impacts?", "redacted_factor", full_brief, flags=re.IGNORECASE)
    r_bad = gates.check_s5_threat_model_grounding(brief_text=broken)
    assert r_bad["gate_name"] == "S5_THREAT_MODEL_GROUNDING"
    assert r_bad["verdict"] == "NO_GO"
    assert any("privacy_impact" in reason for reason in r_bad["reasons"])


def test_planted_fault_s6_authentic_comment_guard() -> None:
    r_boiler = gates.check_s6_authentic_comment_guard(
        sample_comment={
            "author_name": "Morgan Reid",
            "role_context": "Canadian independent systems engineer",
            "body": comment_helper.BUILT_IN_REFERENCE_TEMPLATES["cybersecurity_impact"],
        }
    )
    assert r_boiler["gate_name"] == "S6_AUTHENTIC_COMMENT_GUARD"
    assert r_boiler["verdict"] == "NO_GO"
    assert "BOILERPLATE_DETECTED" in r_boiler["reasons"]


def test_planted_fault_s7_custody_and_git_boundary() -> None:
    r_key = gates.check_s7_custody_and_git_boundary(
        staged_entries=[("secrets/node.key", b"dummy")],
        repo_root=REPO_ROOT,
    )
    assert r_key["gate_name"] == "S7_CUSTODY_AND_GIT_BOUNDARY"
    assert r_key["verdict"] == "NO_GO"

    fake_tl = ("tl" + "pub:") + "abcdef0123456789abcdef0123456789"
    r_tok = gates.check_s7_custody_and_git_boundary(
        staged_entries=[("docs/leak.md", f"node={fake_tl}".encode("utf-8"))],
        repo_root=REPO_ROOT,
    )
    assert r_tok["gate_name"] == "S7_CUSTODY_AND_GIT_BOUNDARY"
    assert r_tok["verdict"] == "NO_GO"

    r_nonstdlib = gates.check_s7_custody_and_git_boundary(
        staged_entries=[("sovereign_lab/bad_mod.py", b"import requests\n")],
        repo_root=REPO_ROOT,
    )
    assert r_nonstdlib["gate_name"] == "S7_CUSTODY_AND_GIT_BOUNDARY"
    assert r_nonstdlib["verdict"] == "NO_GO"
    assert any("NON_STDLIB_IMPORT" in reason for reason in r_nonstdlib["reasons"])

    # Live PQ age secret key blocked even on an exempt policy file path!
    fake_pq_age = ("AGE-SECRET-" + "KEY-PQ-1") + ("Z" * 24)
    r_pq_age = gates.check_s7_custody_and_git_boundary(
        staged_entries=[("sovereign_lab/contracts.py", f"# {fake_pq_age}\n".encode("utf-8"))],
        repo_root=REPO_ROOT,
    )
    assert r_pq_age["gate_name"] == "S7_CUSTODY_AND_GIT_BOUNDARY"
    assert r_pq_age["verdict"] == "NO_GO"
    assert any("FORBIDDEN_LIVE_SECRET" in reason for reason in r_pq_age["reasons"])

    r_ovpn = gates.check_s7_custody_and_git_boundary(
        staged_entries=[("vpn/client.ovpn", b"client\n")],
        repo_root=REPO_ROOT,
    )
    assert r_ovpn["gate_name"] == "S7_CUSTODY_AND_GIT_BOUNDARY"
    assert r_ovpn["verdict"] == "NO_GO"

    # Explicit unreadable staged dict entry (bytes=None) MUST NOT fall back to working-tree README.md!
    r_unreadable_dict = gates.check_s7_custody_and_git_boundary(
        staged_entries=[{"path": "README.md", "bytes": None}],
        repo_root=REPO_ROOT,
    )
    assert r_unreadable_dict["gate_name"] == "S7_CUSTODY_AND_GIT_BOUNDARY"
    assert r_unreadable_dict["verdict"] == "NO_GO"
    assert any("UNREADABLE_FILE" in reason for reason in r_unreadable_dict["reasons"])

    # Late NUL byte past offset 8192 MUST fail closed across the entire blob!
    r_late_nul = gates.check_s7_custody_and_git_boundary(
        staged_entries=[("docs/late_nul.md", (b"A" * 10000) + b"\x00" + (b"B" * 16))],
        repo_root=REPO_ROOT,
    )
    assert r_late_nul["gate_name"] == "S7_CUSTODY_AND_GIT_BOUNDARY"
    assert r_late_nul["verdict"] == "NO_GO"
    assert any("FORBIDDEN_BINARY_NUL" in reason for reason in r_late_nul["reasons"])


def test_s7_empty_scan_and_partial_git_enumeration_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Empty directory with no sovereign_lab/ and zero files MUST fail closed!
    empty_dir = tmp_path / "empty_repo"
    empty_dir.mkdir()
    r_empty = gates.check_s7_custody_and_git_boundary(repo_root=empty_dir)
    assert r_empty["verdict"] == "NO_GO"
    assert any("EMPTY_SCAN_SET" in reason for reason in r_empty["reasons"])

    # Explicit empty staged_entries ([] or {}) MUST also fail closed!
    for empty_staged in ([], {}):
        r_empty_staged = gates.check_s7_custody_and_git_boundary(
            staged_entries=empty_staged,
            repo_root=REPO_ROOT,
        )
        assert r_empty_staged["verdict"] == "NO_GO"
        assert any("EMPTY_SCAN_SET" in reason for reason in r_empty_staged["reasons"])

    # If tracked `git ls-files -z` fails while untracked succeeds, fallback to os.walk MUST still scan files!
    real_run = subprocess.run

    def _fake_run(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if isinstance(cmd, list) and "ls-files" in cmd and "--others" not in cmd:
            return subprocess.CompletedProcess(cmd, 128, b"", b"simulated git failure")
        if isinstance(cmd, list) and "ls-files" in cmd and "--others" in cmd:
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        return real_run(cmd, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(gates.subprocess, "run", _fake_run)
    entries, _ = gates._collect_repo_entries(REPO_ROOT)
    assert len(entries) >= 20


def test_linux_posture_collectors_fail_closed_when_live_tools_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Even if `ssh` client exists or static config files exist, Linux collectors MUST NOT infer GO
    # when live `sshd -T`, `ufw status verbose`, or `resolvectl status` are denied or missing.
    monkeypatch.setattr(
        posture_audit,
        "_run_readonly_cmd",
        lambda cmd, timeout_s=4: (1, "", "permission denied"),
    )

    # Case 1: Tools present on PATH, live commands denied (e.g. non-root)
    monkeypatch.setattr(posture_audit.shutil, "which", lambda name: f"/usr/sbin/{name}")
    w_ssh: list[str] = []
    assert posture_audit._collect_ssh_posture("linux", w_ssh) == ([], None, "unverified")
    assert any("unverified" in w for w in w_ssh)

    w_fw: list[str] = []
    assert posture_audit._collect_firewall_posture("linux", w_fw) == (None, None, None)
    assert any("unverified" in w for w in w_fw)

    w_dns: list[str] = []
    assert posture_audit._collect_encrypted_dns("linux", w_dns) == (None, [])
    assert any("unverified" in w for w in w_dns)

    # Case 2: Tools completely absent from host (independent of host/CI runner packages)
    monkeypatch.setattr(posture_audit.shutil, "which", lambda name: None)
    monkeypatch.setattr(posture_audit.os.path, "exists", lambda p: False)
    w_ssh_missing: list[str] = []
    assert posture_audit._collect_ssh_posture("linux", w_ssh_missing) == ([], None, "unverified")
    assert any("unverified" in w for w in w_ssh_missing)

    w_fw_missing: list[str] = []
    assert posture_audit._collect_firewall_posture("linux", w_fw_missing) == (None, None, None)
    assert any("unverified" in w for w in w_fw_missing)

    w_dns_missing: list[str] = []
    assert posture_audit._collect_encrypted_dns("linux", w_dns_missing) == (None, [])
    assert any("unverified" in w for w in w_dns_missing)

    # Linux playbook parity: wildcard SSH (22) & Tailscale (41641) pass ONLY when ufw default-deny is active,
    # while any unexpected port (e.g., 0.0.0.0:8080) or inactive firewall still fails closed.
    linux_snap = posture_audit.reference_hardened_snapshot()
    linux_snap["os_family"] = "linux"
    linux_snap["firewall_enabled"] = True
    linux_snap["firewall_default_deny_inbound"] = True
    linux_snap["wildcard_listeners"] = ["0.0.0.0:22", "[::]:22", "0.0.0.0:41641"]
    assert posture_audit.evaluate_posture_snapshot(linux_snap)["verdict"] == "GO"

    linux_bad_port = dict(linux_snap)
    linux_bad_port["wildcard_listeners"] = ["0.0.0.0:22", "0.0.0.0:8080"]
    rep_bad = posture_audit.evaluate_posture_snapshot(linux_bad_port)
    assert rep_bad["verdict"] == "NO_GO"
    assert "no_unexpected_wildcard_listeners" in rep_bad["failed_checks"]

    linux_no_fw = dict(linux_snap)
    linux_no_fw["firewall_default_deny_inbound"] = False
    linux_no_fw["stealth_mode_enabled"] = False
    rep_no_fw = posture_audit.evaluate_posture_snapshot(linux_no_fw)
    assert rep_no_fw["verdict"] == "NO_GO"
    assert "no_unexpected_wildcard_listeners" in rep_no_fw["failed_checks"]

    # Listener collector failure MUST return None and evaluate NO_GO (never fail-open empty list!)
    w_listen_fail: list[str] = []
    assert posture_audit._collect_wildcard_listeners("linux", w_listen_fail) is None
    assert any("unverified" in w for w in w_listen_fail)
    snap_listen_none = posture_audit.reference_hardened_snapshot()
    snap_listen_none["wildcard_listeners"] = None
    rep_listen_none = posture_audit.evaluate_posture_snapshot(snap_listen_none)
    assert rep_listen_none["verdict"] == "NO_GO"
    assert "no_unexpected_wildcard_listeners" in rep_listen_none["failed_checks"]

    # macOS scutil --dns must NOT false-pass on unrelated 'https://' text outside structured protocol/nameserver lines
    monkeypatch.setattr(
        posture_audit,
        "_run_readonly_cmd",
        lambda cmd, timeout_s=4: (
            0,
            "resolver #1\n  search domain[0] : https://example.com\n  nameserver[0] : 192.0.2.53\n",
            "",
        ),
    )
    w_dns_mac: list[str] = []
    enc_mac, resolvers_mac = posture_audit._collect_encrypted_dns("darwin", w_dns_mac)
    assert enc_mac is False
    assert resolvers_mac == ["192.0.2.53"]


def test_isolated_cli_subcommands(tmp_path: Path) -> None:
    cli_bin = REPO_ROOT / "bin" / "sovereign-lab.py"

    p_hash = subprocess.run(
        [sys.executable, "-I", str(cli_bin), "contract-hash", "--raw"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert p_hash.stdout.strip() == contracts.gate_contract_sha256()

    p_verify = subprocess.run(
        [sys.executable, "-I", str(cli_bin), "verify-all"],
        capture_output=True,
        text=True,
        check=True,
    )
    verify_json = json.loads(p_verify.stdout)
    assert verify_json["verdict"] == "GO"
    assert verify_json["passed_count"] == 7

    p_bad_lab = subprocess.run(
        [sys.executable, "-I", str(cli_bin), "run-lab", "--bind-host", "0.0.0.0"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_bad_lab.returncode != 0
    bad_json = json.loads(p_bad_lab.stdout)
    assert bad_json["verdict"] == "NO_GO"
    assert "LAB_BOUNDARY_VIOLATION" in bad_json["error"]

    # Non-dict JSON snapshot must return structured NO_GO error (never uncaught traceback)
    bad_snap = tmp_path / "list_snap.json"
    bad_snap.write_text("[1, 2, 3]\n", encoding="utf-8")
    p_bad_snap = subprocess.run(
        [sys.executable, "-I", str(cli_bin), "audit-local", "--snapshot-json", str(bad_snap)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_bad_snap.returncode == 2
    assert json.loads(p_bad_snap.stdout)["error"].startswith("SNAPSHOT_INVALID_TYPE")

    # Live Tailnet Lock disablement secret blocked even on an exempt policy file!
    fake_dis = ("disablement-" + "secret:") + ("a1b2c3d4" * 4)
    r_dis = gates.check_s7_custody_and_git_boundary(
        staged_entries=[("BUILD_FRAME.md", f"backup={fake_dis}\n".encode("utf-8"))],
        repo_root=REPO_ROOT,
    )
    assert r_dis["gate_name"] == "S7_CUSTODY_AND_GIT_BOUNDARY"
    assert r_dis["verdict"] == "NO_GO"

    # Home paths, private IPv4/IPv6, emails, and cloud/GitHub/Tailscale tokens refused UNCONDITIONALLY (even on BUILD_FRAME.md!)
    fake_home_bytes = (b"file=/Users/" + b"alice/secrets.txt\n")
    r_home = gates.check_s7_custody_and_git_boundary(
        staged_entries=[("BUILD_FRAME.md", fake_home_bytes)],
        repo_root=REPO_ROOT,
    )
    assert r_home["gate_name"] == "S7_CUSTODY_AND_GIT_BOUNDARY"
    assert r_home["verdict"] == "NO_GO"
    assert any("FORBIDDEN_HOME_PATH_LEAK" in reason for reason in r_home["reasons"])

    for label, payload in (
        ("cgnat_ip", b"host=" + b"100.64." + b"0.99\n"),
        ("rfc1918_172", b"host=" + b"172.16." + b"4.5\n"),
        ("ts_ipv6", b"host=" + b"fd7a" + b":115c:a1e0::42\n"),
        ("gh_token", b"tok=" + b"ghp_" + (b"A" * 38) + b"\n"),
        ("aws_key", b"key=" + b"AKIA" + b"IOSFODNN7EXAMPLE\n"),
        ("ts_auth", b"ts=" + b"tskey-auth-" + b"k123456CNTRL-abcdef123456\n"),
        ("personal_email", b"contact=" + b"alice@" + b"gmail.com\n"),
    ):
        r_leak = gates.check_s7_custody_and_git_boundary(
            staged_entries=[("BUILD_FRAME.md", payload)],
            repo_root=REPO_ROOT,
        )
        assert r_leak["verdict"] == "NO_GO", f"S7 failed to block {label}"

    for bad_path in (".envrc", "id_ed25519_sk_primary", "known_hosts", "my.mobileconfig"):
        r_path = gates.check_s7_custody_and_git_boundary(
            staged_entries=[(bad_path, b"placeholder\n")],
            repo_root=REPO_ROOT,
        )
        assert r_path["verdict"] == "NO_GO", f"S7 failed to block sensitive path {bad_path}"

    # draft-comment --out must refuse to overwrite an existing file (non-destructive safety floor)
    existing_out = tmp_path / "already_exists.md"
    existing_out.write_text("existing content\n", encoding="utf-8")
    orig_body = (
        "As an independent Canadian software operator managing community network infrastructure, "
        "I am submitting technical observations regarding proposed Part 2 regulations under Bill C-22. "
        "Strong user-held end-to-end encryption shields essential operational coordination, financial systems, "
        "and diagnostic telemetry from ransomware actors and state-backed intrusions. Requiring "
        "centralized access portals and six-month metadata lakes increases breach blast radius and "
        "maintenance overhead during the urgent post-quantum transition window."
    )
    p_no_clobber = subprocess.run(
        [
            sys.executable,
            "-I",
            str(cli_bin),
            "draft-comment",
            "--author",
            "Taylor Vance",
            "--role",
            "Canadian network infrastructure operator",
            "--body",
            orig_body,
            "--out",
            str(existing_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_no_clobber.returncode == 2
    assert "OUTPUT_FILE_EXISTS" in json.loads(p_no_clobber.stdout)["error"]
    assert existing_out.read_text(encoding="utf-8") == "existing content\n"
