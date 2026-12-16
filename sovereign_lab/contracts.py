"""Frozen constants, safety floors, and S1-S7 validation gate definitions for c22-sovereign-lab.

100% pure Python 3.9+ stdlib only. Mirrored verbatim in BUILD_FRAME.md and hashed
into `gate_contract_sha256()`.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

SCHEMA_VERSION: str = "1.0.0"

# Hard lawful & defensive safety floors (NEVER relax)
LOCAL_LAB_ONLY: bool = True
EXTERNAL_TARGETS_ALLOWED: bool = False
AUTOMATED_SUBMISSIONS_ALLOWED: bool = False
DESTRUCTIVE_HOST_CHANGES_ALLOWED: bool = False
LOOPBACK_BIND_HOSTS: tuple[str, ...] = ("127.0.0.1", "::1")

# Mock SAAIA-style lawful-access gateway parameters
METADATA_RETENTION_DAYS: int = 180
DEFAULT_SIM_USERS: int = 24
DEFAULT_SIM_MESSAGES: int = 120
PEDAGOGICAL_LAB_CIPHER_ONLY: bool = True
SEALED_ENVELOPE_PAD_BYTES: int = 512

# Post-quantum cryptography standards baseline (post Dec 2, 2026 advisory)
PREFERRED_PQ_SSH_KEX: tuple[str, ...] = (
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)
LEGACY_CLASSICAL_SSH_KEX_PREFIXES: tuple[str, ...] = (
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-",
    "curve25519-sha256",
)
APPROVED_NIST_PQC_STANDARDS: tuple[str, ...] = (
    "FIPS 203 (ML-KEM)",
    "FIPS 204 (ML-DSA)",
    "FIPS 205 (SLH-DSA)",
)

# Authentic public comment helper bounds (anti-boilerplate, zero bots)
COMMENT_MIN_ORIGINAL_WORDS: int = 60
COMMENT_MAX_BOILERPLATE_SIMILARITY: float = 0.45
STATUTORY_GIC_FACTORS: tuple[str, ...] = (
    "technical_feasibility",
    "compliance_cost",
    "cybersecurity_impact",
    "privacy_impact",
)

# Frozen S1-S7 validation gates
GATE_DEFINITIONS: tuple[tuple[str, str], ...] = (
    ("S1", "S1_LAB_ISOLATION"),
    ("S2", "S2_GATEWAY_FAILURE_PROOF"),
    ("S3", "S3_ZERO_KNOWLEDGE_E2EE_PROOF"),
    ("S4", "S4_PQ_LOCKDOWN_POSTURE"),
    ("S5", "S5_THREAT_MODEL_GROUNDING"),
    ("S6", "S6_AUTHENTIC_COMMENT_GUARD"),
    ("S7", "S7_CUSTODY_AND_GIT_BOUNDARY"),
)

# Forbidden filenames/extensions & custody tokens for S7
FORBIDDEN_TRACKED_EXTENSIONS: tuple[str, ...] = (
    ".pem",
    ".key",
    ".ppk",
    ".asc",
    ".der",
    ".ovpn",
    ".p12",
    ".pfx",
    ".p8",
    ".jks",
    ".kdbx",
    ".age",
    ".gpg",
    ".pcap",
    ".pcapng",
    ".sqlite",
    ".sqlite3",
    ".db",
    ".pdf",
    ".zim",
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".zst",
    ".7z",
    ".iso",
    ".dmg",
)
FORBIDDEN_EXACT_BASENAMES: tuple[str, ...] = (
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "credentials.json",
    "secrets.json",
)
FORBIDDEN_DIRS: tuple[str, ...] = (
    "secrets",
    "vaults",
    "host_dumps",
    "live_audits",
    "private_maps",
)
FORBIDDEN_CUSTODY_TOKENS: tuple[str, ...] = (
    "AGE-SECRET-KEY-",
    "BEGIN PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN PGP PRIVATE KEY BLOCK",
    "tlpub:",
    "tlpriv:",
    "nlpriv:",
    "privkey:",
    "disablement-secret:",
)


def frozen_contract_payload() -> dict[str, Any]:
    """Return canonical dictionary hashed by `gate_contract_sha256()`."""
    return {
        "schema_version": SCHEMA_VERSION,
        "local_lab_only": LOCAL_LAB_ONLY,
        "external_targets_allowed": EXTERNAL_TARGETS_ALLOWED,
        "automated_submissions_allowed": AUTOMATED_SUBMISSIONS_ALLOWED,
        "destructive_host_changes_allowed": DESTRUCTIVE_HOST_CHANGES_ALLOWED,
        "loopback_bind_hosts": list(LOOPBACK_BIND_HOSTS),
        "metadata_retention_days": METADATA_RETENTION_DAYS,
        "default_sim_users": DEFAULT_SIM_USERS,
        "default_sim_messages": DEFAULT_SIM_MESSAGES,
        "pedagogical_lab_cipher_only": PEDAGOGICAL_LAB_CIPHER_ONLY,
        "sealed_envelope_pad_bytes": SEALED_ENVELOPE_PAD_BYTES,
        "preferred_pq_ssh_kex": list(PREFERRED_PQ_SSH_KEX),
        "legacy_classical_ssh_kex_prefixes": list(LEGACY_CLASSICAL_SSH_KEX_PREFIXES),
        "approved_nist_pqc_standards": list(APPROVED_NIST_PQC_STANDARDS),
        "comment_min_original_words": COMMENT_MIN_ORIGINAL_WORDS,
        "comment_max_boilerplate_similarity": COMMENT_MAX_BOILERPLATE_SIMILARITY,
        "statutory_gic_factors": list(STATUTORY_GIC_FACTORS),
        "gate_definitions": [[s, f] for s, f in GATE_DEFINITIONS],
        "forbidden_tracked_extensions": list(FORBIDDEN_TRACKED_EXTENSIONS),
        "forbidden_exact_basenames": list(FORBIDDEN_EXACT_BASENAMES),
        "forbidden_dirs": list(FORBIDDEN_DIRS),
        "forbidden_custody_tokens": list(FORBIDDEN_CUSTODY_TOKENS),
    }


def gate_contract_sha256() -> str:
    """Compute deterministic 64-lowercase-hex SHA-256 digest of all frozen contracts."""
    raw = json.dumps(
        frozen_contract_payload(),
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()
