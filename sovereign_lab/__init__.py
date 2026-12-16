"""C-22 Sovereign Lab — pure-stdlib isolated defensive lab & PQ lockdown auditor."""

from __future__ import annotations

from sovereign_lab.contracts import (
    AUTOMATED_SUBMISSIONS_ALLOWED,
    DESTRUCTIVE_HOST_CHANGES_ALLOWED,
    EXTERNAL_TARGETS_ALLOWED,
    GATE_DEFINITIONS,
    LOCAL_LAB_ONLY,
    LOOPBACK_BIND_HOSTS,
    SCHEMA_VERSION,
    gate_contract_sha256,
)

__all__ = [
    "AUTOMATED_SUBMISSIONS_ALLOWED",
    "DESTRUCTIVE_HOST_CHANGES_ALLOWED",
    "EXTERNAL_TARGETS_ALLOWED",
    "GATE_DEFINITIONS",
    "LOCAL_LAB_ONLY",
    "LOOPBACK_BIND_HOSTS",
    "SCHEMA_VERSION",
    "gate_contract_sha256",
]
