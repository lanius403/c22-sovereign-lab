"""Frozen S1-S7 validation gates for c22-sovereign-lab.

100% pure Python 3.9+ standard library only. Evaluates all seven frozen contracts
defined in `sovereign_lab/contracts.py` and mirrored in `BUILD_FRAME.md`, failing
closed (`NO_GO`) on any architectural, grounding, anti-boilerplate, or custody breach.
"""

from __future__ import annotations

import ast
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import sysconfig
from typing import Any, Mapping, Sequence

from sovereign_lab import comment_helper, contracts, posture_audit

DEFAULT_BRIEF_RELPATH: str = "docs/C22_TECHNICAL_THREAT_MODEL_AND_GAZETTE_BRIEF.md"

# Files that legitimately define or test the frozen custody policy token names.
# Files that legitimately list custody-token definition literals ONLY.
# Live secrets, private IPs, home paths, emails, and hostnames are enforced UNCONDITIONALLY on EVERY file.
TOKEN_EXEMPT_PATHS: frozenset[str] = frozenset(
    {
        "sovereign_lab/contracts.py",
        "sovereign_lab/gates.py",
        "sovereign_lab/posture_audit.py",
        "BUILD_FRAME.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        "pipeline/check_coherence.py",
        "pipeline/git-hooks/pre-commit",
        "tests/test_planted_faults.py",
        "tests/test_posture_and_comments.py",
    }
)

_FORBIDDEN_PATH_EXTRA_RE = re.compile(
    r"(?:^|/)(?:\.env(?:rc)?(?:$|\.)|\.netrc$|\.npmrc$|\.pypirc$|\.git-credentials$"
    r"|known_hosts$|authorized_keys$|tailscaled\.state$|id_(?:rsa|ed25519|ecdsa)[^/]*$"
    r"|[^/]*(?:secret|credentials)[^/]*$)"
    r"|\.(?:tfstate|mobileconfig|keychain-db)$",
    re.IGNORECASE,
)
_PRIVATE_HOME_PATH_RE = re.compile(
    rb"(?i)(?:/(?:Users|home)/(?!<name>|Shared\b)[A-Za-z0-9._-]+(?=[/\s\"'`)]|$)|/var/"
    + rb"folders/|/Volumes/[A-Za-z0-9._ -]+|/root/[A-Za-z0-9._-]+|[A-Z]:\\Users\\(?!<name>)[A-Za-z0-9._-]+)"
)
_IPV4_CANDIDATE_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_PRIVATE_RE = re.compile(
    rb"(?i)(?:\b" + rb"fd7a" + rb":115c:a1e0:[0-9a-f:]*|\bf[cd][0-9a-f]{2}:[0-9a-f:]+|\bfe80:[0-9a-f:]+)"
)
_EMAIL_RE = re.compile(rb"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_ALLOWED_EMAIL_DOMAINS: frozenset[bytes] = frozenset(
    {b"openssh.com", b"libssh.org", b"users.noreply.github.com", b"example.com"}
)
_PRIVATE_HOST_RE = re.compile(rb"(?i)\b(?:[a-z0-9-]+\.ts\.net|[a-z0-9-]+\.local)\b")
_SSH_PUBKEY_COMMENT_RE = re.compile(
    rb"(?:ssh-(?:ed25519|rsa)|sk-ssh-ed25519@openssh\.com)\s+AAAA[A-Za-z0-9+/=]+\s+\S+@\S+"
)
_ALLOWED_DOC_IPS: frozenset[str] = frozenset({".".join(("100", "100", "100", "100"))})
_FORBIDDEN_IPV4_NETS = tuple(
    ipaddress.ip_network(f"{'.'.join(octets)}/{prefix}")
    for octets, prefix in (
        (("10", "0", "0", "0"), 8),
        (("172", "16", "0", "0"), 12),
        (("192", "168", "0", "0"), 16),
        (("169", "254", "0", "0"), 16),
        (("100", "64", "0", "0"), 10),
    )
)

# Live-secret payload patterns enforced UNCONDITIONALLY even on policy-definition files.
_LIVE_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    (
        "live_age_secret_key",
        re.compile(rb"AGE-SECRET-" + rb"KEY-(?:PQ-)?1[A-Z0-9]{16,}"),
    ),
    (
        "live_pem_private_key",
        re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE " + rb"KEY(?: BLOCK)?-----"),
    ),
    (
        "live_putty_private_key",
        re.compile(rb"PuTTY-User-Key-" + rb"File-"),
    ),
    (
        "live_tailnet_key",
        re.compile(
            rb"(?:tl" + rb"pub|tl" + rb"priv|nl" + rb"priv|priv" + rb"key|disablement-" + rb"secret):[0-9A-Za-z+/=_-]{16,}"
        ),
    ),
    (
        "live_tailscale_auth_key",
        re.compile(rb"tskey-(?:auth|api|client|scim|webhook)-[A-Za-z0-9]+-[A-Za-z0-9]+"),
    ),
    (
        "live_wireguard_private_key",
        re.compile(rb"(?i)(?:private|preshared)[_ -]?key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9+/]{42,43}="),
    ),
    (
        "live_github_token",
        re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    ),
    (
        "live_aws_access_key",
        re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ),
    (
        "live_api_secret_key",
        re.compile(rb"(?:sk-ant-[a-z]+\d{2}-[A-Za-z0-9_-]{32,}|\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,})"),
    ),
    (
        "live_cloud_or_slack_key",
        re.compile(rb"(?:\bxox[abposr]-[A-Za-z0-9-]{16,}|\bAIza[0-9A-Za-z_-]{35}\b|\b[rs]k_live_[0-9a-zA-Z]{24,}\b)"),
    ),
)

_BINARY_MAGIC_PREFIXES: tuple[tuple[bytes, str], ...] = (
    (b"%PDF-", "PDF magic (%PDF-)"),
    (b"SQLite format 3", "SQLite magic"),
    (b"ZIM\x04", "ZIM magic"),
    (b"PK\x03\x04", "ZIP archive magic"),
    (b"\x1f\x8b\x08", "GZIP archive magic"),
    (b"version https://git-lfs.github.com/spec/v1", "Git LFS pointer"),
)

_SKIP_WALK_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        "build",
        "dist",
    }
)

_STATUTORY_FACTOR_PATTERNS: dict[str, re.Pattern[str]] = {
    "technical_feasibility": re.compile(r"\btechnical[\s_-]+feasibility\b", re.IGNORECASE),
    "compliance_cost": re.compile(
        r"\b(?:compliance[\s_-]+costs?|costs?\s+of\s+compliance)\b", re.IGNORECASE
    ),
    "cybersecurity_impact": re.compile(r"\bcybersecurity[\s_-]+impacts?\b", re.IGNORECASE),
    "privacy_impact": re.compile(r"\bprivacy[\s_-]+impacts?\b", re.IGNORECASE),
}

_UNCONFIRMED_SECTION_RE = re.compile(
    r"(?im)^(?:#{1,4}\s+|\*{2})[^\n]*\b(?:"
    r"unconfirmed|withheld|limitations?|unknowns?|gaps?|open\s+questions?|cannot\s+be\s+confirmed"
    r")\b"
)

_S6_AUTHENTIC_SAMPLE_BODY: str = (
    "As an independent Canadian software systems engineer and small-business operator, I am "
    "writing to address how technical rules under Bill C-22 Part 2 could affect small "
    "Canadian networks and encrypted operational tools. Reliable end-to-end encryption "
    "protects our operational telemetry, financial administration, and client coordination from "
    "ransomware and foreign intrusion. Introducing centrally managed access gateways or "
    "six-month metadata lakes raises our security exposure and maintenance overhead without "
    "improving resilience. Regulators should publish full compliance cost analyses, protect "
    "user-held post-quantum encryption, and mandate independent audits with verifiable "
    "transparency logs before adopting technical mandates."
)


def default_repo_root() -> Path:
    """Return the repository root directory containing `sovereign_lab/`."""
    return Path(__file__).resolve().parent.parent


def validate_loopback_bind_host(host: str) -> str:
    """Enforce loopback-only bind host allowlist (`127.0.0.1` or `::1`)."""
    cleaned = (host or "").strip()
    if cleaned not in contracts.LOOPBACK_BIND_HOSTS:
        raise ValueError(
            f"LAB_BOUNDARY_VIOLATION: bind host '{cleaned}' is outside loopback allowlist "
            f"{contracts.LOOPBACK_BIND_HOSTS}."
        )
    return cleaned


def _gate_receipt(
    gate_id: str,
    gate_name: str,
    reasons: list[str],
    details: dict[str, Any],
) -> dict[str, Any]:
    passed = len(reasons) == 0
    return {
        "gate_id": gate_id,
        "gate_name": gate_name,
        "passed": passed,
        "verdict": "GO" if passed else "NO_GO",
        "reasons": reasons,
        "details": details,
    }


def _discover_stdlib_module_names() -> frozenset[str]:
    """Return Python stdlib top-level module names (compatible with Python 3.9 and 3.10+)."""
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
        try:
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
        except OSError:
            continue
    return frozenset(names)


_STDLIB_MODULES: frozenset[str] = _discover_stdlib_module_names()


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_strict_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _lookup_metric(container: Mapping[str, Any], key: str, subkeys: Sequence[str] = ()) -> tuple[bool, Any]:
    """Look up a metric directly on container, then inside known sub-dictionaries."""
    if key in container:
        return True, container[key]
    for sub in subkeys:
        child = container.get(sub)
        if isinstance(child, Mapping) and key in child:
            return True, child[key]
    for val in container.values():
        if isinstance(val, Mapping) and key in val:
            return True, val[key]
    return False, None


def _run_lab_lazily() -> tuple[dict[str, Any] | None, str | None]:
    try:
        from sovereign_lab.lab_runner import run_comparative_lab
    except Exception as exc:  # pragma: no cover - defensive fallback
        return None, f"LAB_RUNNER_UNAVAILABLE: {type(exc).__name__}: {exc}"
    try:
        result = run_comparative_lab()
    except Exception as exc:
        return None, f"LAB_EXECUTION_ERROR: {type(exc).__name__}: {exc}"
    if not isinstance(result, Mapping):
        return None, "LAB_RESULT_INVALID: run_comparative_lab() did not return a dict."
    return dict(result), None


# ---------------------------------------------------------------------------
# Gate S1: S1_LAB_ISOLATION
# ---------------------------------------------------------------------------


def check_s1_lab_isolation(
    bind_hosts: Sequence[str] | None = None,
    *,
    local_lab_only: bool | None = None,
    external_targets_allowed: bool | None = None,
    destructive_host_changes_allowed: bool | None = None,
) -> dict[str, Any]:
    """Verify hard loopback isolation and zero external/destructive mutation safety floors."""
    reasons: list[str] = []

    effective_local = contracts.LOCAL_LAB_ONLY if local_lab_only is None else local_lab_only
    effective_ext = (
        contracts.EXTERNAL_TARGETS_ALLOWED
        if external_targets_allowed is None
        else external_targets_allowed
    )
    effective_destr = (
        contracts.DESTRUCTIVE_HOST_CHANGES_ALLOWED
        if destructive_host_changes_allowed is None
        else destructive_host_changes_allowed
    )

    if effective_local is not True:
        reasons.append("LAB_BOUNDARY_VIOLATION: LOCAL_LAB_ONLY must be True.")
    if effective_ext is not False:
        reasons.append("LAB_BOUNDARY_VIOLATION: EXTERNAL_TARGETS_ALLOWED must be False.")
    if effective_destr is not False:
        reasons.append(
            "LAB_BOUNDARY_VIOLATION: DESTRUCTIVE_HOST_CHANGES_ALLOWED must be False."
        )
    if contracts.LOOPBACK_BIND_HOSTS != ("127.0.0.1", "::1"):
        reasons.append(
            f"LAB_BOUNDARY_VIOLATION: LOOPBACK_BIND_HOSTS drifted ({contracts.LOOPBACK_BIND_HOSTS!r})."
        )

    hosts_to_check = (
        list(contracts.LOOPBACK_BIND_HOSTS) if bind_hosts is None else list(bind_hosts)
    )
    if not hosts_to_check:
        reasons.append("LAB_BOUNDARY_VIOLATION: bind_hosts cannot be empty.")
    for host in hosts_to_check:
        try:
            validate_loopback_bind_host(str(host))
        except ValueError as exc:
            reasons.append(str(exc))

    # Active probe verifying non-loopback binds fail closed in our validator (and mock_gateway if present).
    probe_rejected = False
    try:
        validate_loopback_bind_host("0.0.0.0")
    except ValueError:
        probe_rejected = True
    if not probe_rejected:
        reasons.append("LAB_BOUNDARY_VIOLATION: 0.0.0.0 bind probe was not rejected.")

    gateway_probe_rejected: bool | None = None
    try:
        from sovereign_lab.mock_gateway import validate_loopback_bind
    except ImportError:
        validate_loopback_bind = None  # type: ignore[assignment]
    if validate_loopback_bind is not None:
        try:
            validate_loopback_bind("0.0.0.0")
            gateway_probe_rejected = False
            reasons.append(
                "LAB_BOUNDARY_VIOLATION: mock_gateway.validate_loopback_bind accepted 0.0.0.0."
            )
        except Exception:
            gateway_probe_rejected = True

    return _gate_receipt(
        "S1",
        "S1_LAB_ISOLATION",
        reasons,
        {
            "local_lab_only": effective_local,
            "external_targets_allowed": effective_ext,
            "destructive_host_changes_allowed": effective_destr,
            "loopback_bind_hosts": list(contracts.LOOPBACK_BIND_HOSTS),
            "checked_bind_hosts": hosts_to_check,
            "wildcard_probe_rejected": probe_rejected,
            "gateway_wildcard_probe_rejected": gateway_probe_rejected,
        },
    )


# ---------------------------------------------------------------------------
# Gate S2: S2_GATEWAY_FAILURE_PROOF
# ---------------------------------------------------------------------------


def check_s2_gateway_failure_proof(
    lab_result: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify all 4 centralized mock lawful-access gateway architectural failure modes."""
    reasons: list[str] = []

    if contracts.METADATA_RETENTION_DAYS != 180:
        reasons.append(
            f"METADATA_RETENTION_DAYS must be 180 (got {contracts.METADATA_RETENTION_DAYS!r})."
        )

    if lab_result is None:
        computed, err = _run_lab_lazily()
        if err is not None or computed is None:
            reasons.append(err or "LAB_RUNNER_UNAVAILABLE")
            return _gate_receipt("S2", "S2_GATEWAY_FAILURE_PROOF", reasons, {})
        data: Mapping[str, Any] = computed
    else:
        data = lab_result

    gw: Mapping[str, Any] = data
    for key in ("gateway_results", "mock_gateway", "gateway"):
        candidate = data.get(key)
        if isinstance(candidate, Mapping):
            gw = candidate
            break

    has_ret, ret_days = _lookup_metric(gw, "metadata_retention_days")
    if has_ret and (not _is_strict_int(ret_days) or ret_days != contracts.METADATA_RETENTION_DAYS):
        reasons.append(
            f"metadata_retention_days must equal {contracts.METADATA_RETENTION_DAYS} (got {ret_days!r})."
        )

    has_br, br_ratio = _lookup_metric(
        gw, "blast_radius_ratio", ("centralized_blast_radius", "failure_modes")
    )
    if not has_br or not _is_strict_number(br_ratio) or float(br_ratio) != 1.0:
        reasons.append(
            f"centralized blast_radius_ratio must equal 1.0 (got {br_ratio!r})."
        )

    has_drift, drift_undetected = _lookup_metric(
        gw, "drift_undetected", ("software_config_drift", "failure_modes")
    )
    if not has_drift or drift_undetected is not True:
        reasons.append(
            f"software/config drift_undetected must be True (got {drift_undetected!r})."
        )

    has_exfil, residual_exfil = _lookup_metric(
        gw, "residual_exfil_events", ("no_off_switch_persistence", "failure_modes")
    )
    if not has_exfil or not _is_strict_int(residual_exfil) or residual_exfil <= 0:
        reasons.append(
            f"no-off-switch residual_exfil_events must be > 0 (got {residual_exfil!r})."
        )

    has_silent, silent_read = _lookup_metric(
        gw, "silent_read_possible", ("audit_visibility_gap", "failure_modes")
    )
    if not has_silent or silent_read is not True:
        reasons.append(
            f"audit visibility gap silent_read_possible must be True (got {silent_read!r})."
        )

    if "all_four_failure_modes_demonstrated" in gw and gw["all_four_failure_modes_demonstrated"] is not True:
        reasons.append("all_four_failure_modes_demonstrated was False.")

    for mode_key in (
        "centralized_blast_radius",
        "software_config_drift",
        "no_off_switch_persistence",
        "audit_visibility_gap",
    ):
        sub = gw.get(mode_key)
        if isinstance(sub, Mapping) and sub.get("demonstrated") is False:
            reasons.append(f"failure mode '{mode_key}' reported demonstrated=False.")

    return _gate_receipt(
        "S2",
        "S2_GATEWAY_FAILURE_PROOF",
        reasons,
        {
            "metadata_retention_days": ret_days if has_ret else contracts.METADATA_RETENTION_DAYS,
            "blast_radius_ratio": br_ratio,
            "drift_undetected": drift_undetected,
            "residual_exfil_events": residual_exfil,
            "silent_read_possible": silent_read,
        },
    )


# ---------------------------------------------------------------------------
# Gate S3: S3_ZERO_KNOWLEDGE_E2EE_PROOF
# ---------------------------------------------------------------------------


def check_s3_zk_e2ee_proof(
    lab_result: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify zero-knowledge E2EE reference guarantees under full server compromise & tamper."""
    reasons: list[str] = []

    if contracts.PEDAGOGICAL_LAB_CIPHER_ONLY is not True:
        reasons.append("PEDAGOGICAL_LAB_CIPHER_ONLY must be True.")
    if contracts.SEALED_ENVELOPE_PAD_BYTES != 512:
        reasons.append(
            f"SEALED_ENVELOPE_PAD_BYTES must be 512 (got {contracts.SEALED_ENVELOPE_PAD_BYTES!r})."
        )

    if lab_result is None:
        computed, err = _run_lab_lazily()
        if err is not None or computed is None:
            reasons.append(err or "LAB_RUNNER_UNAVAILABLE")
            return _gate_receipt("S3", "S3_ZERO_KNOWLEDGE_E2EE_PROOF", reasons, {})
        data: Mapping[str, Any] = computed
    else:
        data = lab_result

    zk: Mapping[str, Any] = data
    for key in ("zk_e2ee_results", "zk_e2ee", "e2ee"):
        candidate = data.get(key)
        if isinstance(candidate, Mapping):
            zk = candidate
            break

    if "pedagogical_lab_cipher_only" in zk and zk["pedagogical_lab_cipher_only"] is not True:
        reasons.append("zk_e2ee pedagogical_lab_cipher_only must be True.")

    if "sealed_envelope_pad_bytes" in zk:
        pad_val = zk["sealed_envelope_pad_bytes"]
        if not _is_strict_int(pad_val) or pad_val != contracts.SEALED_ENVELOPE_PAD_BYTES:
            reasons.append(
                f"sealed_envelope_pad_bytes must equal {contracts.SEALED_ENVELOPE_PAD_BYTES} (got {pad_val!r})."
            )

    has_pt, pt_bytes = _lookup_metric(zk, "plaintext_recovered_bytes")
    if not has_pt or not _is_strict_int(pt_bytes) or pt_bytes != 0:
        reasons.append(
            f"plaintext_recovered_bytes under full server compromise must be 0 (got {pt_bytes!r})."
        )

    has_sender, sender_exposed = _lookup_metric(zk, "sender_exposed")
    if not has_sender or sender_exposed is not False:
        reasons.append(
            f"sealed-sender sender_exposed must be False (got {sender_exposed!r})."
        )

    if "verdict" in data and data.get("verdict") != "GO":
        reasons.append(f"parent lab_result verdict must be GO (got {data.get('verdict')!r}).")

    if "all_envelopes_uniform_size" in zk and zk["all_envelopes_uniform_size"] is not True:
        reasons.append("all_envelopes_uniform_size must be True.")

    has_total, total_msgs = _lookup_metric(zk, "total_messages")
    has_rt, rt_msgs = _lookup_metric(zk, "roundtrip_verified_messages")
    if not has_rt or not _is_strict_int(rt_msgs) or rt_msgs <= 0:
        reasons.append(
            f"roundtrip_verified_messages must be a positive int (got {rt_msgs!r})."
        )
    elif has_total and _is_strict_int(total_msgs) and rt_msgs != total_msgs:
        reasons.append(
            f"roundtrip_verified_messages ({rt_msgs}) != total_messages ({total_msgs})."
        )

    # Verify fail-closed tamper rejection (ciphertext, nonce, AAD, MAC, and ephemeral key).
    tamper_confirmed = False
    tamper_failed = False
    tamper_observed: dict[str, Any] = {}

    for bool_key in (
        "tamper_rejected",
        "ciphertext_1byte_tamper_rejected",
        "nonce_1byte_tamper_rejected",
        "aad_1byte_tamper_rejected",
        "mac_1byte_tamper_rejected",
        "ephemeral_pub_1byte_tamper_rejected",
        "ciphertext_tamper_rejected",
        "aad_tamper_rejected",
    ):
        found, val = _lookup_metric(zk, bool_key, ("tamper_probe", "tamper_probes"))
        if found:
            tamper_observed[bool_key] = val
            if val is True:
                tamper_confirmed = True
            else:
                tamper_failed = True

    for str_key in ("tamper_status", "tamper_verdict", "tamper_result", "tamper_code"):
        found, val = _lookup_metric(zk, str_key, ("tamper_probe", "tamper_probes"))
        if found:
            tamper_observed[str_key] = val
            if isinstance(val, str) and "TAMPER_REJECTED" in val.upper():
                tamper_confirmed = True
            else:
                tamper_failed = True

    if tamper_failed or not tamper_confirmed:
        reasons.append(
            f"1-byte ciphertext/AAD tamper rejection (TAMPER_REJECTED) not verified (observed={tamper_observed!r})."
        )

    return _gate_receipt(
        "S3",
        "S3_ZERO_KNOWLEDGE_E2EE_PROOF",
        reasons,
        {
            "pedagogical_lab_cipher_only": contracts.PEDAGOGICAL_LAB_CIPHER_ONLY,
            "sealed_envelope_pad_bytes": contracts.SEALED_ENVELOPE_PAD_BYTES,
            "plaintext_recovered_bytes": pt_bytes,
            "sender_exposed": sender_exposed,
            "tamper_observed": tamper_observed,
        },
    )


# ---------------------------------------------------------------------------
# Gate S4: S4_PQ_LOCKDOWN_POSTURE
# ---------------------------------------------------------------------------


def check_s4_pq_lockdown_posture(
    snapshot: Mapping[str, Any] | posture_audit.HostPostureSnapshot | None = None,
    *,
    live_local: bool = False,
) -> dict[str, Any]:
    """Verify read-only December 2026 PQ lockdown posture auditor & invariants."""
    reasons: list[str] = []

    if contracts.DESTRUCTIVE_HOST_CHANGES_ALLOWED is not False:
        reasons.append("DESTRUCTIVE_HOST_CHANGES_ALLOWED must be False.")

    if snapshot is not None:
        audit = posture_audit.evaluate_posture_snapshot(snapshot)
        if audit["verdict"] != "GO":
            reasons.append(
                f"PQ lockdown posture failed controls: {', '.join(audit['failed_checks'])}."
            )
        return _gate_receipt(
            "S4",
            "S4_PQ_LOCKDOWN_POSTURE",
            reasons,
            {
                "mode": "explicit_snapshot",
                "audit_verdict": audit["verdict"],
                "passed_count": audit["passed_count"],
                "total_checks": audit["total_checks"],
                "failed_checks": audit["failed_checks"],
            },
        )

    if live_local:
        audit = posture_audit.audit_local_host()
        if audit["verdict"] != "GO":
            reasons.append(
                f"Local host PQ lockdown posture failed controls: {', '.join(audit['failed_checks'])}."
            )
        return _gate_receipt(
            "S4",
            "S4_PQ_LOCKDOWN_POSTURE",
            reasons,
            {
                "mode": "live_local_host",
                "audit_verdict": audit["verdict"],
                "passed_count": audit["passed_count"],
                "total_checks": audit["total_checks"],
                "failed_checks": audit["failed_checks"],
            },
        )

    # Deterministic self-check mode for verify-all: verify hardened baseline passes,
    # planted classical KEX & disabled Tailnet Lock fail closed, and redaction strips secrets.
    ref_snap = posture_audit.reference_hardened_snapshot()
    ref_audit = posture_audit.evaluate_posture_snapshot(ref_snap)
    if ref_audit["verdict"] != "GO" or ref_audit["passed_count"] != len(posture_audit.CHECK_NAMES):
        reasons.append(
            f"Reference hardened PQ snapshot failed unexpectedly: {ref_audit['failed_checks']}."
        )

    bad_kex_snap = dict(ref_snap)
    bad_kex_snap["ssh_kex_algorithms"] = [
        "ecdh-sha2-nistp256",
        contracts.PREFERRED_PQ_SSH_KEX[0],
    ]
    bad_kex_audit = posture_audit.evaluate_posture_snapshot(bad_kex_snap)
    if bad_kex_audit["verdict"] != "NO_GO" or "ssh_pq_kex_first" not in bad_kex_audit["failed_checks"]:
        reasons.append("Planted classical-first SSH KEX fault was not rejected by S4 auditor.")

    bad_tl_snap = dict(ref_snap)
    bad_tl_snap["tailnet_lock_enabled"] = False
    bad_tl_audit = posture_audit.evaluate_posture_snapshot(bad_tl_snap)
    if bad_tl_audit["verdict"] != "NO_GO" or "tailnet_lock_enabled" not in bad_tl_audit["failed_checks"]:
        reasons.append("Planted disabled Tailnet Lock fault was not rejected by S4 auditor.")

    secret_probe_snap = dict(ref_snap)
    probe_token = "tl" + "pub:0123456789abcdef0123456789abcdef"
    secret_probe_snap["notes"] = [f"probe key {probe_token}"]
    redacted_audit = posture_audit.evaluate_posture_snapshot(secret_probe_snap)
    serialized = json.dumps(redacted_audit)
    if ("tl" + "pub:") in serialized:
        reasons.append("Posture auditor failed to redact Tailnet Lock key material.")

    return _gate_receipt(
        "S4",
        "S4_PQ_LOCKDOWN_POSTURE",
        reasons,
        {
            "mode": "reference_and_fault_self_check",
            "reference_passed_count": ref_audit["passed_count"],
            "total_checks": ref_audit["total_checks"],
            "classical_kex_fault_caught": bad_kex_audit["verdict"] == "NO_GO",
            "tailnet_lock_fault_caught": bad_tl_audit["verdict"] == "NO_GO",
            "secret_redaction_verified": ("tl" + "pub:") not in serialized,
        },
    )


# ---------------------------------------------------------------------------
# Gate S5: S5_THREAT_MODEL_GROUNDING
# ---------------------------------------------------------------------------


def check_s5_threat_model_grounding(
    brief_path: str | Path | None = None,
    *,
    brief_text: str | None = None,
    repo_root: str | Path | None = None,
) -> dict[str, Any]:
    """Verify technical threat model covers all 4 GiC factors, balanced sources, and unconfirmed gaps."""
    reasons: list[str] = []
    source_label = "<inline>"

    text: str | None = brief_text
    if text is None:
        if isinstance(brief_path, str) and ("\n" in brief_path or len(brief_path) > 400):
            # Caller supplied raw markdown text directly as positional argument.
            text = brief_path
        else:
            if brief_path is not None:
                resolved_path = Path(brief_path)
                if not resolved_path.is_absolute() and repo_root is not None:
                    resolved_path = Path(repo_root) / resolved_path
            else:
                root = Path(repo_root) if repo_root is not None else default_repo_root()
                resolved_path = root / DEFAULT_BRIEF_RELPATH
            root_for_label = Path(repo_root).resolve() if repo_root is not None else default_repo_root()
            try:
                source_label = str(resolved_path.resolve().relative_to(root_for_label))
            except ValueError:
                source_label = resolved_path.name
            if not resolved_path.is_file():
                reasons.append(f"BRIEF_NOT_FOUND: {source_label}")
                return _gate_receipt(
                    "S5",
                    "S5_THREAT_MODEL_GROUNDING",
                    reasons,
                    {"source": source_label},
                )
            text = resolved_path.read_text(encoding="utf-8", errors="replace")

    if not text or not text.strip():
        reasons.append("BRIEF_EMPTY: technical brief text is empty.")
        return _gate_receipt("S5", "S5_THREAT_MODEL_GROUNDING", reasons, {"source": source_label})

    # 1. Verify all 4 statutory GiC factors.
    factors_found: dict[str, bool] = {}
    for factor in contracts.STATUTORY_GIC_FACTORS:
        pattern = _STATUTORY_FACTOR_PATTERNS[factor]
        matched = bool(pattern.search(text))
        factors_found[factor] = matched
        if not matched:
            reasons.append(f"MISSING_STATUTORY_FACTOR: {factor}")

    # 2. Verify balanced primary source attribution across all 5 clusters.
    official_ok = bool(
        re.search(r"\b(?:public\s+safety\s+canada|legisinfo|parl\.ca)\b", text, re.IGNORECASE)
    )
    independent_ok = bool(
        re.search(
            r"\b(?:citizen\s+lab|betakit|ablawg|canadian\s+bar\s+association)\b",
            text,
            re.IGNORECASE,
        )
    )
    salt_typhoon_ok = bool(re.search(r"\bsalt\s+typhoon\b", text, re.IGNORECASE)) and bool(
        re.search(r"\b(?:cisa|fbi)\b", text, re.IGNORECASE)
    )
    dec2026_nist_ok = bool(
        re.search(r"\b(?:dec(?:ember)?\.?\s*2,?\s*2026|nist|fips\s*203)\b", text, re.IGNORECASE)
    )
    cccs_ok = bool(
        re.search(
            r"\b(?:itsm\.40\.001|canadian\s+centre\s+for\s+cyber\s+security|cccs)\b",
            text,
            re.IGNORECASE,
        )
    )
    pqc_and_cccs_ok = dec2026_nist_ok and cccs_ok
    literature_ok = bool(
        re.search(
            r"\b(?:keys\s+under\s+doormats|bugs\s+in\s+our\s+pockets)\b",
            text,
            re.IGNORECASE,
        )
    )

    source_clusters = {
        "official_canadian_sources": official_ok,
        "independent_critique_sources": independent_ok,
        "salt_typhoon_and_cisa": salt_typhoon_ok,
        "dec2026_nist_and_cccs_itsm": pqc_and_cccs_ok,
        "exceptional_access_literature": literature_ok,
    }
    for cluster_name, ok in source_clusters.items():
        if not ok:
            reasons.append(f"MISSING_PRIMARY_SOURCE_CLUSTER: {cluster_name}")

    # 3. Verify explicit unconfirmed/limitations section.
    unconfirmed_section_ok = bool(_UNCONFIRMED_SECTION_RE.search(text))
    if not unconfirmed_section_ok:
        reasons.append(
            "MISSING_UNCONFIRMED_OR_LIMITATIONS_SECTION: brief must explicitly document unconfirmed details and limitations."
        )

    return _gate_receipt(
        "S5",
        "S5_THREAT_MODEL_GROUNDING",
        reasons,
        {
            "source": source_label,
            "statutory_factors": factors_found,
            "source_clusters": source_clusters,
            "unconfirmed_section_present": unconfirmed_section_ok,
        },
    )


# ---------------------------------------------------------------------------
# Gate S6: S6_AUTHENTIC_COMMENT_GUARD
# ---------------------------------------------------------------------------


def check_s6_authentic_comment_guard(
    sample_comment: Mapping[str, Any] | None = None,
    *,
    prior_submissions: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Verify anti-boilerplate, manual-only, authentic public-comment guard."""
    reasons: list[str] = []

    if contracts.AUTOMATED_SUBMISSIONS_ALLOWED is not False:
        reasons.append("AUTOMATED_SUBMISSIONS_ALLOWED must be False.")
    if contracts.COMMENT_MIN_ORIGINAL_WORDS != 60:
        reasons.append(
            f"COMMENT_MIN_ORIGINAL_WORDS must be 60 (got {contracts.COMMENT_MIN_ORIGINAL_WORDS!r})."
        )
    if contracts.COMMENT_MAX_BOILERPLATE_SIMILARITY != 0.45:
        reasons.append(
            f"COMMENT_MAX_BOILERPLATE_SIMILARITY must be 0.45 (got {contracts.COMMENT_MAX_BOILERPLATE_SIMILARITY!r})."
        )

    if sample_comment is not None:
        effective_priors = (
            prior_submissions
            if prior_submissions is not None
            else sample_comment.get("prior_submissions")
        )
        validation = comment_helper.validate_authentic_comment(
            author_name=str(sample_comment.get("author_name", "")),
            role_context=str(sample_comment.get("role_context", "")),
            body=str(sample_comment.get("body", "")),
            statutory_factors=sample_comment.get("statutory_factors"),
            prior_submissions=effective_priors,
        )
        if validation["verdict"] != "GO":
            reasons.extend(validation["errors"])
        return _gate_receipt(
            "S6",
            "S6_AUTHENTIC_COMMENT_GUARD",
            reasons,
            {
                "mode": "explicit_comment",
                "validation": validation,
            },
        )

    # Default self-check mode: prove authentic comment passes while short, boilerplate,
    # and bot-authored submissions fail closed.
    good = comment_helper.validate_authentic_comment(
        author_name="Alex Mercer",
        role_context="Canadian small-business operator and software engineer",
        body=_S6_AUTHENTIC_SAMPLE_BODY,
        statutory_factors=["technical_feasibility", "cybersecurity_impact"],
    )
    if good["verdict"] != "GO":
        reasons.append(f"Authentic sample comment failed unexpectedly: {good['errors']}")

    short = comment_helper.validate_authentic_comment(
        author_name="Alex Mercer",
        role_context="Canadian small-business operator and software engineer",
        body="Too short to be a substantive engineering comment on Bill C-22.",
    )
    if short["verdict"] != "NO_GO" or "INSUFFICIENT_ORIGINAL_WORDS" not in short["errors"]:
        reasons.append("Short comment fault was not rejected with INSUFFICIENT_ORIGINAL_WORDS.")

    boilerplate_tpl = comment_helper.BUILT_IN_REFERENCE_TEMPLATES["cybersecurity_impact"]
    boilerplate = comment_helper.validate_authentic_comment(
        author_name="Alex Mercer",
        role_context="Canadian small-business operator and software engineer",
        body=boilerplate_tpl,
    )
    if boilerplate["verdict"] != "NO_GO" or "BOILERPLATE_DETECTED" not in boilerplate["errors"]:
        reasons.append("Boilerplate template copy was not rejected with BOILERPLATE_DETECTED.")

    bot_check = comment_helper.validate_authentic_comment(
        author_name="bot",
        role_context="Canadian small-business operator and software engineer",
        body=_S6_AUTHENTIC_SAMPLE_BODY,
    )
    if bot_check["verdict"] != "NO_GO" or "INVALID_AUTHOR_NAME" not in bot_check["errors"]:
        reasons.append("Placeholder bot author name was not rejected with INVALID_AUTHOR_NAME.")

    return _gate_receipt(
        "S6",
        "S6_AUTHENTIC_COMMENT_GUARD",
        reasons,
        {
            "mode": "guard_self_check",
            "authentic_sample_verdict": good["verdict"],
            "short_fault_rejected": short["verdict"] == "NO_GO",
            "boilerplate_fault_rejected": (
                boilerplate["verdict"] == "NO_GO"
                and "BOILERPLATE_DETECTED" in boilerplate["errors"]
            ),
            "bot_author_rejected": bot_check["verdict"] == "NO_GO",
        },
    )


# ---------------------------------------------------------------------------
# Gate S7: S7_CUSTODY_AND_GIT_BOUNDARY
# ---------------------------------------------------------------------------


def _normalize_rel_path(raw_path: str) -> str:
    norm = raw_path.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _audit_python_source_stdlib(rel_path: str, source: str) -> list[str]:
    violations: list[str] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        return [f"SYNTAX_ERROR: {rel_path}:{exc.lineno}: {exc.msg}"]

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top_mod = alias.name.split(".", 1)[0]
                if top_mod != "sovereign_lab" and top_mod not in _STDLIB_MODULES:
                    violations.append(
                        f"NON_STDLIB_IMPORT: {rel_path}:{node.lineno} imports '{alias.name}'"
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                continue
            if not node.module:
                continue
            top_mod = node.module.split(".", 1)[0]
            if top_mod != "sovereign_lab" and top_mod not in _STDLIB_MODULES:
                violations.append(
                    f"NON_STDLIB_IMPORT: {rel_path}:{node.lineno} imports from '{node.module}'"
                )
    return violations


def _check_entry_path_and_content(rel_path: str, raw_bytes: bytes | None) -> list[str]:
    violations: list[str] = []
    norm = _normalize_rel_path(rel_path)
    low = norm.lower()
    parts = [p for p in norm.split("/") if p]
    basename = parts[-1] if parts else norm
    basename_low = basename.lower()

    if _FORBIDDEN_PATH_EXTRA_RE.search(norm):
        violations.append(f"FORBIDDEN_SENSITIVE_PATH: {norm}")

    for ext in contracts.FORBIDDEN_TRACKED_EXTENSIONS:
        if low.endswith(ext.lower()):
            violations.append(f"FORBIDDEN_EXTENSION ({ext}): {norm}")
            break

    if basename_low in {b.lower() for b in contracts.FORBIDDEN_EXACT_BASENAMES}:
        violations.append(f"FORBIDDEN_BASENAME: {norm}")

    forbidden_dir_set = {d.lower() for d in contracts.FORBIDDEN_DIRS}
    for segment in parts[:-1]:
        if segment.lower() in forbidden_dir_set:
            violations.append(f"FORBIDDEN_DIR ({segment}): {norm}")
            break

    if raw_bytes is None:
        violations.append(f"UNREADABLE_FILE: {norm}")
        return violations

    head = raw_bytes[:256]
    for magic, label in _BINARY_MAGIC_PREFIXES:
        if magic == b"%PDF-":
            if magic in head[:16]:
                violations.append(f"FORBIDDEN_BINARY_MAGIC ({label}): {norm}")
                break
        elif head.startswith(magic):
            violations.append(f"FORBIDDEN_BINARY_MAGIC ({label}): {norm}")
            break
    if len(raw_bytes) >= 263 and raw_bytes[257:263] in (b"ustar\x00", b"ustar "):
        violations.append(f"FORBIDDEN_BINARY_MAGIC (TAR archive ustar): {norm}")
    if b"\x00" in raw_bytes:
        violations.append(f"FORBIDDEN_BINARY_NUL: {norm}")

    # Live secrets, home paths, private/CGNAT/IPv6 IPs, emails & hostnames are enforced UNCONDITIONALLY on EVERY file.
    for secret_label, secret_re in _LIVE_SECRET_PATTERNS:
        if secret_re.search(raw_bytes):
            violations.append(f"FORBIDDEN_LIVE_SECRET ({secret_label}): {norm}")

    if _PRIVATE_HOME_PATH_RE.search(raw_bytes):
        violations.append(f"FORBIDDEN_HOME_PATH_LEAK ([REDACTED_HOME_PATH]): {norm}")

    for m_ip in _IPV4_CANDIDATE_RE.finditer(raw_bytes):
        ip_str = m_ip.group(0).decode("ascii", errors="ignore")
        if ip_str in _ALLOWED_DOC_IPS:
            continue
        try:
            addr = ipaddress.IPv4Address(ip_str)
        except ValueError:
            continue
        if any(addr in net for net in _FORBIDDEN_IPV4_NETS):
            violations.append(f"FORBIDDEN_PRIVATE_IP_LEAK ([REDACTED_IPV4]): {norm}")
            break

    if _IPV6_PRIVATE_RE.search(raw_bytes):
        violations.append(f"FORBIDDEN_PRIVATE_IP_LEAK ([REDACTED_IPV6]): {norm}")

    if _SSH_PUBKEY_COMMENT_RE.search(raw_bytes):
        violations.append(f"FORBIDDEN_SSH_PUBKEY_IDENTITY: {norm}")

    for m_em in _EMAIL_RE.finditer(raw_bytes):
        email_b = m_em.group(0).lower()
        domain_b = email_b.rsplit(b"@", 1)[-1]
        if domain_b not in _ALLOWED_EMAIL_DOMAINS:
            violations.append(f"FORBIDDEN_EMAIL_PII ([REDACTED_EMAIL]): {norm}")
            break

    if _PRIVATE_HOST_RE.search(raw_bytes):
        violations.append(f"FORBIDDEN_PRIVATE_HOSTNAME ([REDACTED_HOST]): {norm}")

    if norm not in TOKEN_EXEMPT_PATHS:
        text = raw_bytes.decode("utf-8", errors="replace")
        for token in contracts.FORBIDDEN_CUSTODY_TOKENS:
            if token in text:
                violations.append(f"FORBIDDEN_CUSTODY_TOKEN ({token}): {norm}")

    return violations


def _coerce_staged_entries(
    staged_entries: Any,
    root: Path,
) -> list[tuple[str, bytes | None]]:
    items: list[tuple[str, bytes | None]] = []

    def _to_bytes(val: Any) -> bytes | None:
        if val is None:
            return None
        if isinstance(val, bytes):
            return val
        if isinstance(val, bytearray):
            return bytes(val)
        return str(val).encode("utf-8")

    if isinstance(staged_entries, Mapping):
        for k, v in staged_entries.items():
            items.append((_normalize_rel_path(str(k)), _to_bytes(v)))
        return items

    for entry in staged_entries:
        if isinstance(entry, str):
            norm = _normalize_rel_path(entry)
            disk_path = root / norm
            content = disk_path.read_bytes() if disk_path.is_file() else None
            items.append((norm, content))
        elif isinstance(entry, Mapping):
            path_val = _normalize_rel_path(str(entry.get("path", "")))
            has_explicit_content = any(k in entry for k in ("bytes", "content", "text"))
            raw_content = (
                entry.get("bytes")
                if "bytes" in entry
                else entry.get("content")
                if "content" in entry
                else entry.get("text")
            )
            if has_explicit_content:
                content = _to_bytes(raw_content)
            elif path_val:
                disk_path = root / path_val
                content = disk_path.read_bytes() if disk_path.is_file() else None
            else:
                content = None
            items.append((path_val, content))
        elif isinstance(entry, (tuple, list)) and len(entry) >= 2:
            items.append((_normalize_rel_path(str(entry[0])), _to_bytes(entry[1])))
        else:
            items.append((_normalize_rel_path(str(entry)), None))
    return items


def _collect_repo_entries(root: Path) -> tuple[list[tuple[str, bytes | None]], list[str]]:
    rel_paths: set[str] = set()
    used_git = False
    if (root / ".git").exists():
        try:
            git_paths: set[str] = set()
            all_git_ok = True
            for git_args in (
                ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "-z"],
                [
                    "git",
                    "-C",
                    str(root),
                    "-c",
                    "core.quotepath=false",
                    "ls-files",
                    "--others",
                    "--exclude-standard",
                    "-z",
                ],
            ):
                proc = subprocess.run(git_args, capture_output=True, check=False, timeout=5)
                if proc.returncode != 0:
                    all_git_ok = False
                    break
                for raw in proc.stdout.split(b"\x00"):
                    if raw:
                        git_paths.add(
                            _normalize_rel_path(raw.decode("utf-8", errors="surrogateescape"))
                        )
            if all_git_ok:
                rel_paths = git_paths
                used_git = True
        except (OSError, subprocess.SubprocessError):
            used_git = False

    if not used_git:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [
                d
                for d in dirnames
                if d not in _SKIP_WALK_DIRS and not d.endswith(".egg-info")
            ]
            for fname in filenames:
                full = Path(dirpath) / fname
                rel_paths.add(_normalize_rel_path(str(full.relative_to(root))))

    entries: list[tuple[str, bytes | None]] = []
    symlinks: list[str] = []
    for rel in sorted(rel_paths):
        full = root / rel
        if full.is_symlink():
            symlinks.append(rel)
            entries.append((rel, None))
            continue
        raw: bytes | None = None
        try:
            if full.is_file():
                raw = full.read_bytes()
        except OSError:
            raw = None
        entries.append((rel, raw))
    return entries, symlinks


def check_s7_custody_and_git_boundary(
    staged_entries: Any = None,
    repo_root: str | Path | None = None,
) -> dict[str, Any]:
    """Verify pure-stdlib AST imports under sovereign_lab/ and zero custody/secret/binary leaks."""
    root = Path(repo_root).resolve() if repo_root is not None else default_repo_root()
    reasons: list[str] = []

    # 1. Pure Python 3.9+ stdlib AST audit over sovereign_lab/**/*.py on disk.
    pkg_dir = root / "sovereign_lab"
    ast_audited_files: list[str] = []
    if pkg_dir.is_dir():
        for py_file in sorted(pkg_dir.rglob("*.py")):
            if "__pycache__" in py_file.parts:
                continue
            rel = _normalize_rel_path(str(py_file.relative_to(root)))
            if py_file.is_symlink():
                reasons.append(f"FORBIDDEN_SYMLINK: {rel}")
                continue
            ast_audited_files.append(rel)
            try:
                src = py_file.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                reasons.append(f"READ_ERROR: {rel}: {exc}")
                continue
            reasons.extend(_audit_python_source_stdlib(rel, src))
    elif staged_entries is None:
        reasons.append(f"PACKAGE_DIR_MISSING: {pkg_dir}")

    # 2. Scan staged entries (if provided) or repository files for forbidden paths/tokens/magic/symlinks.
    symlinks_found: list[str] = []
    if staged_entries is not None:
        entries = _coerce_staged_entries(staged_entries, root)
    else:
        entries, symlinks_found = _collect_repo_entries(root)

    if staged_entries is None and not entries:
        reasons.append("EMPTY_SCAN_SET: no repository files enumerated")

    for link_rel in symlinks_found:
        reasons.append(f"FORBIDDEN_SYMLINK: {link_rel}")

    symlink_set = set(symlinks_found)
    for rel_path, raw_bytes in entries:
        if rel_path in symlink_set:
            continue
        reasons.extend(_check_entry_path_and_content(rel_path, raw_bytes))
        if (
            staged_entries is not None
            and rel_path.startswith("sovereign_lab/")
            and rel_path.endswith(".py")
            and raw_bytes is not None
        ):
            ast_audited_files.append(rel_path)
            reasons.extend(
                _audit_python_source_stdlib(
                    rel_path, raw_bytes.decode("utf-8", errors="replace")
                )
            )

    return _gate_receipt(
        "S7",
        "S7_CUSTODY_AND_GIT_BOUNDARY",
        reasons,
        {
            "repo_root": root.name,
            "mode": "explicit_staged_entries" if staged_entries is not None else "repository_scan",
            "entries_scanned": len(entries),
            "ast_audited_files": sorted(set(ast_audited_files)),
            "stdlib_only_verified": not any(
                r.startswith("NON_STDLIB_IMPORT:") or r.startswith("SYNTAX_ERROR:")
                for r in reasons
            ),
        },
    )


# ---------------------------------------------------------------------------
# Unified S1-S7 Aggregator
# ---------------------------------------------------------------------------


def evaluate_all_gates(
    *,
    bind_hosts: Sequence[str] | None = None,
    lab_result: Mapping[str, Any] | None = None,
    posture_snapshot: Mapping[str, Any] | posture_audit.HostPostureSnapshot | None = None,
    live_posture: bool = False,
    brief_path: str | Path | None = None,
    brief_text: str | None = None,
    sample_comment: Mapping[str, Any] | None = None,
    prior_submissions: Sequence[str] | None = None,
    staged_entries: Any = None,
    repo_root: str | Path | None = None,
) -> dict[str, Any]:
    """Evaluate all 7 frozen S1-S7 gates and emit a canonical GO/NO_GO receipt."""
    # Run comparative lab once and share between S2 and S3 when not supplied.
    shared_lab: Mapping[str, Any] | None = lab_result
    if shared_lab is None:
        computed_lab, _ = _run_lab_lazily()
        if computed_lab is not None:
            shared_lab = computed_lab

    ordered_results = [
        check_s1_lab_isolation(bind_hosts=bind_hosts),
        check_s2_gateway_failure_proof(lab_result=shared_lab),
        check_s3_zk_e2ee_proof(lab_result=shared_lab),
        check_s4_pq_lockdown_posture(snapshot=posture_snapshot, live_local=live_posture),
        check_s5_threat_model_grounding(
            brief_path=brief_path,
            brief_text=brief_text,
            repo_root=repo_root,
        ),
        check_s6_authentic_comment_guard(
            sample_comment=sample_comment,
            prior_submissions=prior_submissions,
        ),
        check_s7_custody_and_git_boundary(
            staged_entries=staged_entries,
            repo_root=repo_root,
        ),
    ]

    expected_names = [full_name for _, full_name in contracts.GATE_DEFINITIONS]
    by_name: dict[str, dict[str, Any]] = {}
    for receipt in ordered_results:
        r_name = str(receipt.get("gate_name", ""))
        if r_name in by_name:
            raise RuntimeError(f"Duplicate gate receipt emitted for {r_name!r}")
        by_name[r_name] = receipt
    if set(by_name.keys()) != set(expected_names):
        raise RuntimeError(
            f"Gate receipt mismatch: emitted={sorted(by_name.keys())} vs expected={sorted(expected_names)}"
        )
    gates_map: dict[str, dict[str, Any]] = {name: by_name[name] for name in expected_names}

    fails = [name for name in expected_names if not gates_map[name]["passed"]]
    passed_count = len(expected_names) - len(fails)

    return {
        "schema_version": contracts.SCHEMA_VERSION,
        "gate_contract_sha256": contracts.gate_contract_sha256(),
        "verdict": "GO" if not fails else "NO_GO",
        "passed_count": passed_count,
        "total_gates": len(expected_names),
        "fails": fails,
        "gates": gates_map,
    }
