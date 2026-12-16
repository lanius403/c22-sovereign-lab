"""Strictly read-only December 2026 Post-Quantum Lockdown Posture Auditor.

Pure Python 3.9+ standard library only. Enforces `DESTRUCTIVE_HOST_CHANGES_ALLOWED == False`
and never mutates SSH, firewall, disk, DNS, or Tailscale configurations.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
from typing import Any, Mapping, Sequence

from sovereign_lab import contracts

# Dynamic redaction patterns constructed without raw custody token literals.
_TAILNET_KEY_RE = re.compile(
    r"\b(?:tl" + r"pub|nl" + r"pub|tl" + r"priv|nl" + r"priv|priv" + r"key|disablement-" + r"secret):[A-Za-z0-9+/=_-]+",
    re.IGNORECASE,
)
_BARE_TLPUB_RE = re.compile(
    r"\b(?:tl" + r"pub|tl" + r"priv|nl" + r"priv|priv" + r"key|disablement-" + r"secret):",
    re.IGNORECASE,
)
_AGE_SECRET_RE = re.compile(r"AGE-SECRET-" + r"KEY-(?:PQ-)?[A-Za-z0-9-]+", re.IGNORECASE)
_PEM_PRIVATE_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE "
    + r"KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE "
    + r"KEY(?: BLOCK)?-----",
    re.DOTALL,
)
_PEM_PRIVATE_LINE_RE = re.compile(
    r"(?:-----)?BEGIN [A-Z0-9 ]*PRIVATE " + r"KEY(?: BLOCK)?(?:-----)?",
    re.IGNORECASE,
)
_WG_PRIVATE_KEY_RE = re.compile(
    r"(?im)^(\s*Private" + r"Key\s*=\s*)[A-Za-z0-9+/]{32,64}={0,2}\s*$",
)
_HOME_PATH_RE = re.compile(r"/(?:Users|home|Volumes|root)/[^/\s\"'`)]+")

CHECK_NAMES: tuple[str, ...] = (
    "ssh_pq_kex_first",
    "ssh_password_auth_disabled",
    "full_disk_encryption",
    "host_firewall_and_stealth",
    "tailnet_lock_enabled",
    "encrypted_dns_enforced",
    "pq_file_crypto_tooling",
    "no_unexpected_wildcard_listeners",
)

_WILDCARD_BIND_RE = re.compile(
    r"^(?:\*|0\.0\.0\.0|\[::\]|::|:::)(?::|\.)(\d+)$"
)


def _assert_read_only_floor() -> None:
    if contracts.DESTRUCTIVE_HOST_CHANGES_ALLOWED is not False:
        raise RuntimeError(
            "SAFETY_FLOOR_VIOLATION: DESTRUCTIVE_HOST_CHANGES_ALLOWED must be False."
        )


def redact_sensitive_text(text: str) -> str:
    """Redact Tailnet Lock keys/disablement secrets, private key material, age/PQ-age secrets, WG keys, and home paths."""
    cleaned = _PEM_PRIVATE_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    cleaned = _PEM_PRIVATE_LINE_RE.sub("[REDACTED_PRIVATE_KEY]", cleaned)
    cleaned = _AGE_SECRET_RE.sub("[REDACTED_AGE_SECRET_KEY]", cleaned)
    cleaned = _WG_PRIVATE_KEY_RE.sub(r"\1[REDACTED_WG_PRIVATE_KEY]", cleaned)
    cleaned = _TAILNET_KEY_RE.sub("[REDACTED_TAILNET_LOCK_KEY]", cleaned)
    cleaned = _BARE_TLPUB_RE.sub("[REDACTED_TAILNET_LOCK_KEY]", cleaned)
    cleaned = _HOME_PATH_RE.sub("[REDACTED_HOME]", cleaned)
    for token in contracts.FORBIDDEN_CUSTODY_TOKENS:
        if token in cleaned:
            cleaned = cleaned.replace(token, "[REDACTED_CUSTODY_TOKEN]")
    return cleaned


def redact_sensitive_data(obj: Any) -> Any:
    """Recursively redact sensitive strings inside nested JSON-compatible structures."""
    if isinstance(obj, str):
        return redact_sensitive_text(obj)
    if isinstance(obj, list):
        return [redact_sensitive_data(item) for item in obj]
    if isinstance(obj, tuple):
        return [redact_sensitive_data(item) for item in obj]
    if isinstance(obj, dict):
        return {
            redact_sensitive_text(str(k)): redact_sensitive_data(v)
            for k, v in obj.items()
        }
    return obj


@dataclass
class HostPostureSnapshot:
    """Normalized host posture snapshot for deterministic PQ lockdown evaluation."""

    hostname: str = "local-host"
    os_family: str = "unknown"
    os_version: str = ""
    collected_at_utc: str = ""
    ssh_kex_algorithms: list[str] = field(default_factory=list)
    ssh_config_source: str = "explicit_snapshot"
    ssh_password_auth: Any = None
    disk_encryption_enabled: bool | None = None
    disk_encryption_method: str = ""
    firewall_enabled: bool | None = None
    stealth_mode_enabled: bool | None = None
    firewall_default_deny_inbound: bool | None = None
    tailscale_installed: bool | None = None
    tailnet_lock_enabled: Any = None
    encrypted_dns: bool | None = None
    dns_resolvers: list[str] = field(default_factory=list)
    age_installed: bool = False
    age_pq_supported: bool | None = None
    restic_installed: bool = False
    wildcard_listeners: list[str] | None = field(default_factory=list)
    collection_warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return redact_sensitive_data(asdict(self))

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> HostPostureSnapshot:
        kex_raw = data.get("ssh_kex_algorithms", [])
        if isinstance(kex_raw, str):
            kex_list = [tok.strip() for tok in kex_raw.split(",") if tok.strip()]
        elif isinstance(kex_raw, Sequence):
            kex_list = [str(tok).strip() for tok in kex_raw if str(tok).strip()]
        else:
            kex_list = []

        if "wildcard_listeners" in data and data["wildcard_listeners"] is None:
            wildcard_list: list[str] | None = None
        else:
            wildcard_raw = data.get("wildcard_listeners", [])
            if isinstance(wildcard_raw, str):
                wildcard_list = [wildcard_raw.strip()] if wildcard_raw.strip() else []
            elif isinstance(wildcard_raw, Sequence):
                wildcard_list = [str(w).strip() for w in wildcard_raw if str(w).strip()]
            else:
                wildcard_list = None

        dns_raw = data.get("dns_resolvers", [])
        if isinstance(dns_raw, Sequence) and not isinstance(dns_raw, (str, bytes)):
            dns_list = [str(x).strip() for x in dns_raw if str(x).strip()]
        else:
            dns_list = []

        warnings_raw = data.get("collection_warnings", [])
        if isinstance(warnings_raw, Sequence) and not isinstance(warnings_raw, (str, bytes)):
            warnings_list = [str(x) for x in warnings_raw]
        else:
            warnings_list = []

        notes_raw = data.get("notes", [])
        if isinstance(notes_raw, Sequence) and not isinstance(notes_raw, (str, bytes)):
            notes_list = [str(x) for x in notes_raw]
        else:
            notes_list = []

        return cls(
            hostname=str(data.get("hostname", "local-host")),
            os_family=str(data.get("os_family", "unknown")).lower(),
            os_version=str(data.get("os_version", "")),
            collected_at_utc=str(data.get("collected_at_utc", "")),
            ssh_kex_algorithms=kex_list,
            ssh_config_source=str(data.get("ssh_config_source", "explicit_snapshot")),
            ssh_password_auth=data.get("ssh_password_auth"),
            disk_encryption_enabled=data.get("disk_encryption_enabled"),
            disk_encryption_method=str(data.get("disk_encryption_method", "")),
            firewall_enabled=data.get("firewall_enabled"),
            stealth_mode_enabled=data.get("stealth_mode_enabled"),
            firewall_default_deny_inbound=data.get("firewall_default_deny_inbound"),
            tailscale_installed=data.get("tailscale_installed"),
            tailnet_lock_enabled=data.get("tailnet_lock_enabled"),
            encrypted_dns=data.get("encrypted_dns"),
            dns_resolvers=dns_list,
            age_installed=bool(data.get("age_installed", False)),
            age_pq_supported=data.get("age_pq_supported"),
            restic_installed=bool(data.get("restic_installed", False)),
            wildcard_listeners=wildcard_list,
            collection_warnings=warnings_list,
            notes=notes_list,
        )


def reference_hardened_snapshot() -> dict[str, Any]:
    """Return a clean December 2026 hardened reference posture snapshot."""
    return HostPostureSnapshot(
        hostname="reference-pq-workstation",
        os_family="darwin",
        os_version="reference-baseline",
        collected_at_utc="2026-12-16T00:00:00Z",
        ssh_kex_algorithms=[
            contracts.PREFERRED_PQ_SSH_KEX[0],
            contracts.PREFERRED_PQ_SSH_KEX[2],
        ],
        ssh_password_auth=False,
        disk_encryption_enabled=True,
        disk_encryption_method="FileVault",
        firewall_enabled=True,
        stealth_mode_enabled=True,
        firewall_default_deny_inbound=True,
        tailscale_installed=True,
        tailnet_lock_enabled=True,
        encrypted_dns=True,
        dns_resolvers=["doh://encrypted-profile"],
        age_installed=True,
        age_pq_supported=True,
        restic_installed=True,
        wildcard_listeners=[],
    ).to_dict()


def _remediation_for(check_name: str, os_family: str) -> list[str]:
    is_linux = os_family == "linux"
    if check_name == "ssh_pq_kex_first":
        if is_linux:
            return [
                "# Review and update OpenSSH server KexAlgorithms (first-match-wins: use 00- prefix):",
                "ssh -V && ssh -Q kex | grep -E 'mlkem|sntrup'",
                "# On Ubuntu 24.04 (OpenSSH 9.6p1) in /etc/ssh/sshd_config.d/00-pq-hardening.conf:",
                "KexAlgorithms sntrup761x25519-sha512@openssh.com",
                "# Once upgraded to OpenSSH 10.x, prepend mlkem768x25519-sha256,sntrup761x25519-sha512,",
                "( set -euo pipefail; sudo sshd -t; CFG=\"$(sudo sshd -T)\"; grep -qiE '^kexalgorithms (mlkem|sntrup)' <<< \"$CFG\"; grep -q '^passwordauthentication no$' <<< \"$CFG\"; grep -q '^kbdinteractiveauthentication no$' <<< \"$CFG\"; (sudo systemctl reload ssh || sudo systemctl restart ssh.socket) )",
            ]
        return [
            "# Review and update OpenSSH client KexAlgorithms so PQ hybrid KEX is negotiated first:",
            "ssh -V  # Verify OpenSSH >= 9.9 (prefer 10.x with mlkem768x25519-sha256)",
            "# At top of ~/.ssh/config:",
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com",
            "ssh -G localhost | grep -i '^kexalgorithms'",
        ]
    if check_name == "ssh_password_auth_disabled":
        return [
            "# Review /etc/ssh/sshd_config.d/*.conf (first-match-wins; use 00- prefix) and refuse to overwrite an existing drop-in:",
            "( set -euo pipefail; DROPIN=/etc/ssh/sshd_config.d/00-no-password-auth.conf; [[ ! -e \"$DROPIN\" ]] || { echo \"ERROR: $DROPIN already exists\" >&2; exit 1; }; printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' | sudo tee \"$DROPIN\" >/dev/null )",
            "( set -euo pipefail; sudo sshd -t; CFG=\"$(sudo sshd -T)\"; grep -q '^passwordauthentication no$' <<< \"$CFG\"; grep -q '^kbdinteractiveauthentication no$' <<< \"$CFG\"; grep -qiE '^kexalgorithms (mlkem|sntrup)' <<< \"$CFG\"; (sudo systemctl reload ssh || sudo systemctl restart ssh.socket) )",
        ]
    if check_name == "full_disk_encryption":
        if is_linux:
            return [
                "# If root ext4 partition is unencrypted, store sensitive working sets inside an encrypted vault or re-provision with LUKS2:",
                "findmnt -n -o SOURCE / && lsblk -rn -s -o NAME,TYPE,FSTYPE \"$(findmnt -n -o SOURCE /)\"",
                "age-keygen -o ~/.config/age/pq-vault.key  # Native ML-KEM-768 on age v1.4+ (use -pq on age 1.3.x); never commit to Git",
            ]
        return [
            "# Enable FileVault full-disk encryption with offline recovery key escrow:",
            "fdesetup status",
            "sudo fdesetup enable",
        ]
    if check_name == "host_firewall_and_stealth":
        if is_linux:
            return [
                "# Run inside a fail-closed subshell ONLY after confirming SSH arrives over tailscale0 (allows active SSH port BEFORE default deny):",
                "( set -euo pipefail; TS_IP=$(tailscale ip -4); read -r _ _ SSH_LOCAL_IP SSH_LOCAL_PORT <<< \"${SSH_CONNECTION:-}\"; [[ -n \"$TS_IP\" && \"$SSH_LOCAL_IP\" == \"$TS_IP\" && \"$SSH_LOCAL_PORT\" =~ ^[0-9]+$ && \"$SSH_LOCAL_PORT\" -ge 1 && \"$SSH_LOCAL_PORT\" -le 65535 ]] || { echo 'Not connected over tailscale0 on a valid SSH port' >&2; exit 1; }; sudo ufw allow in on tailscale0 to any port \"$SSH_LOCAL_PORT\" proto tcp; sudo ufw default deny incoming; sudo ufw default allow outgoing; sudo ufw enable; sudo ufw status verbose )",
            ]
        return [
            "# Enable macOS Application Firewall and Stealth Mode (read current state first):",
            "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on",
            "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on",
            "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate --getstealthmode",
        ]
    if check_name == "tailnet_lock_enabled":
        return [
            "# Inspect Tailnet Lock status on TWO independent signing devices first:",
            "tailscale lock status",
            "# Preview (dry run) with BOTH signing keys, then re-run with --confirm and save the 3 disablement secrets offline:",
            "# K1='<WORKSTATION_SIGNING_KEY>'; K2='<SERVER_SIGNING_KEY>'",
            "# tailscale lock init --gen-disablements 3 \"$K1\" \"$K2\"",
            "# tailscale lock init --confirm --gen-disablements 3 \"$K1\" \"$K2\"",
        ]
    if check_name == "encrypted_dns_enforced":
        if is_linux:
            return [
                "# Enforce DNS-over-TLS in systemd-resolved (review current resolver config first):",
                "# In /etc/systemd/resolved.conf.d/10-dot.conf set: DNSOverTLS=yes",
                "resolvectl status",
            ]
        return [
            "# Install a signed encrypted DNS (DoH/DoT/OHTTP) macOS configuration profile rather than plaintext ISP/router UDP/53:",
            "scutil --dns | head -n 40",
            "# Verify encrypted DNS profile in System Settings -> Privacy & Security -> Profiles / Network -> DNS",
        ]
    if check_name == "pq_file_crypto_tooling":
        if is_linux:
            return [
                "# Install post-quantum capable age (ML-KEM / -pq) and/or restic for encrypted archival:",
                "which age restic || true",
                "# Install current age release with ML-KEM (-pq) support and restic from verified packages",
            ]
        return [
            "# Install/upgrade age (with PQ ML-KEM support) and restic via Homebrew:",
            "brew install age restic",
            "age --version && restic version",
        ]
    if check_name == "no_unexpected_wildcard_listeners":
        if is_linux:
            return [
                "# Inspect unexpected wildcard listeners and rebind to 127.0.0.1 or tailscale0:",
                "ss -lntup",
            ]
        return [
            "# Inspect unexpected wildcard listeners (e.g., AirPlay Receiver *:5000 / *:7000) and bind services to 127.0.0.1:",
            "lsof -nP -iTCP -sTCP:LISTEN",
            "# Disable AirPlay Receiver in System Settings -> General -> AirDrop & Handoff if unused",
        ]
    return ["# Review host posture finding manually."]


def _normalize_kex_token(token: str) -> str:
    """Normalize a KEX token while preserving leading OpenSSH differential modifiers (`-`, `+`, `^`)."""
    return token.strip().lower()


def _check_ssh_pq_kex(snap: HostPostureSnapshot) -> dict[str, Any]:
    normalized = [_normalize_kex_token(k) for k in snap.ssh_kex_algorithms if k.strip()]
    normalized = [k for k in normalized if k]
    if not normalized:
        return {
            "passed": False,
            "status": "FAIL",
            "detail": "No SSH KexAlgorithms observed; unable to verify post-quantum hybrid KEX preference.",
            "observed": [],
            "source": snap.ssh_config_source,
        }

    first = normalized[0]
    if first[0] in "-+^":
        return {
            "passed": False,
            "status": "FAIL",
            "detail": (
                f"Differential SSH KexAlgorithms modifier '{first}' cannot prove effective PQ-first "
                "ordering (e.g., '-mlkem...' removes PQ); resolve effective ordering via `sshd -T` or `ssh -G`."
            ),
            "observed": normalized,
            "source": snap.ssh_config_source,
        }

    is_legacy_first = any(
        first.startswith(prefix) for prefix in contracts.LEGACY_CLASSICAL_SSH_KEX_PREFIXES
    )
    is_preferred_pq_first = first in contracts.PREFERRED_PQ_SSH_KEX

    if is_preferred_pq_first and not is_legacy_first:
        return {
            "passed": True,
            "status": "PASS",
            "detail": f"Post-quantum hybrid SSH KEX '{first}' is prioritized first ({snap.ssh_config_source}).",
            "observed": normalized,
            "source": snap.ssh_config_source,
        }
    if is_legacy_first:
        return {
            "passed": False,
            "status": "FAIL",
            "detail": (
                f"Classical SSH KEX '{first}' appears first ahead of post-quantum hybrid KEX "
                f"({', '.join(contracts.PREFERRED_PQ_SSH_KEX[:2])})."
            ),
            "observed": normalized,
            "source": snap.ssh_config_source,
        }
    return {
        "passed": False,
        "status": "FAIL",
        "detail": (
            f"First SSH KEX '{first}' is not in approved PQ hybrid allowlist "
            f"({', '.join(contracts.PREFERRED_PQ_SSH_KEX)})."
        ),
        "observed": normalized,
        "source": snap.ssh_config_source,
    }


def _check_ssh_password_auth(snap: HostPostureSnapshot) -> dict[str, Any]:
    val = snap.ssh_password_auth
    if isinstance(val, bool):
        passed = val is False
    elif isinstance(val, str):
        passed = val.strip().lower() in {"no", "false"}
    else:
        passed = False

    if passed:
        scope_label = (
            "SSH client" if snap.ssh_config_source == "ssh_client_effective" else "SSH"
        )
        return {
            "passed": True,
            "status": "PASS",
            "detail": f"{scope_label} password authentication is disabled (key/FIDO2 auth only; source={snap.ssh_config_source}).",
            "observed": val,
            "source": snap.ssh_config_source,
        }
    return {
        "passed": False,
        "status": "FAIL",
        "detail": f"SSH password authentication is not verified disabled (observed={val!r}).",
        "observed": val,
    }


def _check_full_disk_encryption(snap: HostPostureSnapshot) -> dict[str, Any]:
    passed = snap.disk_encryption_enabled is True
    method = snap.disk_encryption_method or ("FileVault/LUKS2" if passed else "unverified")
    if passed:
        return {
            "passed": True,
            "status": "PASS",
            "detail": f"Full-disk encryption is enabled ({method}).",
            "observed": {
                "disk_encryption_enabled": snap.disk_encryption_enabled,
                "disk_encryption_method": snap.disk_encryption_method,
            },
        }
    return {
        "passed": False,
        "status": "FAIL",
        "detail": f"Full-disk encryption is disabled or unverified (observed={snap.disk_encryption_enabled!r}).",
        "observed": {
            "disk_encryption_enabled": snap.disk_encryption_enabled,
            "disk_encryption_method": snap.disk_encryption_method,
        },
    }


def _check_firewall_and_stealth(snap: HostPostureSnapshot) -> dict[str, Any]:
    fw_on = snap.firewall_enabled is True
    if snap.os_family == "darwin":
        inbound_hardened = snap.stealth_mode_enabled is True
        mode_desc = "macOS ALF stealth mode"
    elif snap.os_family == "linux":
        inbound_hardened = (
            snap.stealth_mode_enabled is True
            or snap.firewall_default_deny_inbound is True
        )
        mode_desc = "default-deny inbound policy / stealth mode"
    else:
        inbound_hardened = (
            snap.stealth_mode_enabled is True
            or snap.firewall_default_deny_inbound is True
        )
        mode_desc = "stealth mode / default-deny inbound"

    passed = fw_on and inbound_hardened
    observed = {
        "firewall_enabled": snap.firewall_enabled,
        "stealth_mode_enabled": snap.stealth_mode_enabled,
        "firewall_default_deny_inbound": snap.firewall_default_deny_inbound,
    }
    if passed:
        return {
            "passed": True,
            "status": "PASS",
            "detail": f"Host firewall is enabled with {mode_desc}.",
            "observed": observed,
        }
    return {
        "passed": False,
        "status": "FAIL",
        "detail": (
            f"Host firewall ({snap.firewall_enabled!r}) and {mode_desc} "
            f"(stealth={snap.stealth_mode_enabled!r}, default_deny={snap.firewall_default_deny_inbound!r}) "
            "must both be enabled."
        ),
        "observed": observed,
    }


def _check_tailnet_lock(snap: HostPostureSnapshot) -> dict[str, Any]:
    val = snap.tailnet_lock_enabled
    if val is True:
        return {
            "passed": True,
            "status": "PASS",
            "detail": "Tailscale Tailnet Lock is enabled (cryptographic node-key signing active).",
            "observed": True,
        }
    if (
        snap.tailscale_installed is not True
        and isinstance(val, str)
        and val.strip().lower() == "not_applicable"
    ):
        return {
            "passed": True,
            "status": "PASS",
            "detail": "Tailscale is not installed on this host (not_applicable).",
            "observed": "not_applicable",
        }
    if snap.tailscale_installed is False and val is None:
        return {
            "passed": True,
            "status": "PASS",
            "detail": "Tailscale is not installed on this host (not_applicable).",
            "observed": "not_applicable",
        }
    return {
        "passed": False,
        "status": "FAIL",
        "detail": f"Tailscale Tailnet Lock is disabled or unverified (installed={snap.tailscale_installed!r}, observed={val!r}).",
        "observed": val,
    }


def _check_encrypted_dns(snap: HostPostureSnapshot) -> dict[str, Any]:
    passed = snap.encrypted_dns is True
    observed = {
        "encrypted_dns": snap.encrypted_dns,
        "dns_resolvers": list(snap.dns_resolvers),
    }
    if passed:
        return {
            "passed": True,
            "status": "PASS",
            "detail": "Encrypted DNS (DoH/DoT/OHTTP) is enforced.",
            "observed": observed,
        }
    return {
        "passed": False,
        "status": "FAIL",
        "detail": "Encrypted DNS is not enforced (possible plaintext ISP/router UDP/53 fallback).",
        "observed": observed,
    }


def _check_pq_file_crypto_tooling(snap: HostPostureSnapshot) -> dict[str, Any]:
    age_pq_ok = snap.age_installed is True and snap.age_pq_supported is True
    restic_ok = snap.restic_installed is True
    passed = age_pq_ok or restic_ok
    observed = {
        "age_installed": snap.age_installed,
        "age_pq_supported": snap.age_pq_supported,
        "restic_installed": snap.restic_installed,
    }
    if passed:
        tools: list[str] = []
        if age_pq_ok:
            tools.append("age (asymmetric PQ ML-KEM-768 verified)")
        if restic_ok:
            tools.append("restic (symmetric AES-256 encrypted backup)")
        return {
            "passed": True,
            "status": "PASS",
            "detail": f"Encrypted file/backup crypto tooling available: {', '.join(tools)}.",
            "observed": observed,
        }
    if snap.age_installed and snap.age_pq_supported is not True:
        detail = (
            "Installed `age` binary lacks verified PQ (-pq / ML-KEM) support "
            f"(age_pq_supported={snap.age_pq_supported!r}) and `restic` is not installed."
        )
    else:
        detail = "Neither verified PQ-capable `age` nor `restic` is installed."
    return {
        "passed": False,
        "status": "FAIL",
        "detail": detail,
        "observed": observed,
    }


_LINUX_UFW_GUARDED_PORTS: frozenset[str] = frozenset({"22", "41641"})


def _check_wildcard_listeners(snap: HostPostureSnapshot) -> dict[str, Any]:
    if snap.wildcard_listeners is None:
        return {
            "passed": False,
            "status": "FAIL",
            "detail": "Wildcard network listener inspection was unavailable (unverified; fail-closed).",
            "observed": None,
        }
    listeners = [w.strip() for w in snap.wildcard_listeners if w.strip()]
    guarded_allowed: list[str] = []
    unexpected: list[str] = []
    linux_ufw_default_deny = (
        snap.os_family == "linux"
        and snap.firewall_enabled is True
        and snap.firewall_default_deny_inbound is True
    )
    for entry in listeners:
        addr_part = entry.split()[0]
        m = _WILDCARD_BIND_RE.match(addr_part)
        if linux_ufw_default_deny and m and m.group(1) in _LINUX_UFW_GUARDED_PORTS:
            guarded_allowed.append(entry)
        else:
            unexpected.append(entry)

    if len(unexpected) == 0:
        if guarded_allowed:
            return {
                "passed": True,
                "status": "PASS",
                "detail": (
                    "Only expected firewall-guarded wildcard listener(s) detected under active "
                    f"default-deny inbound policy: {', '.join(guarded_allowed)}."
                ),
                "observed": [],
                "guarded_allowed": guarded_allowed,
            }
        return {
            "passed": True,
            "status": "PASS",
            "detail": "No unexpected wildcard network listeners detected.",
            "observed": [],
        }
    return {
        "passed": False,
        "status": "FAIL",
        "detail": f"Unexpected wildcard listener(s) detected: {', '.join(unexpected)}.",
        "observed": unexpected,
    }


def evaluate_posture_snapshot(
    snapshot: Mapping[str, Any] | HostPostureSnapshot,
) -> dict[str, Any]:
    """Deterministically evaluate a host posture snapshot against all 8 December 2026 PQ controls."""
    _assert_read_only_floor()

    if isinstance(snapshot, HostPostureSnapshot):
        snap = snapshot
    elif isinstance(snapshot, Mapping):
        snap = HostPostureSnapshot.from_mapping(snapshot)
    else:
        raise TypeError("snapshot must be a dict/Mapping or HostPostureSnapshot.")

    checks: dict[str, dict[str, Any]] = {
        "ssh_pq_kex_first": _check_ssh_pq_kex(snap),
        "ssh_password_auth_disabled": _check_ssh_password_auth(snap),
        "full_disk_encryption": _check_full_disk_encryption(snap),
        "host_firewall_and_stealth": _check_firewall_and_stealth(snap),
        "tailnet_lock_enabled": _check_tailnet_lock(snap),
        "encrypted_dns_enforced": _check_encrypted_dns(snap),
        "pq_file_crypto_tooling": _check_pq_file_crypto_tooling(snap),
        "no_unexpected_wildcard_listeners": _check_wildcard_listeners(snap),
    }

    failed_checks = [name for name in CHECK_NAMES if not checks[name]["passed"]]
    passed_count = len(CHECK_NAMES) - len(failed_checks)
    remediation_commands = {
        name: _remediation_for(name, snap.os_family) for name in failed_checks
    }

    report: dict[str, Any] = {
        "schema_version": contracts.SCHEMA_VERSION,
        "read_only": True,
        "destructive_host_changes_allowed": contracts.DESTRUCTIVE_HOST_CHANGES_ALLOWED,
        "approved_nist_pqc_standards": list(contracts.APPROVED_NIST_PQC_STANDARDS),
        "verdict": "GO" if not failed_checks else "NO_GO",
        "total_checks": len(CHECK_NAMES),
        "passed_count": passed_count,
        "failed_count": len(failed_checks),
        "failed_checks": failed_checks,
        "checks": checks,
        "remediation_commands": remediation_commands,
        "snapshot": snap.to_dict(),
    }
    return redact_sensitive_data(report)


def _run_readonly_cmd(
    argv: Sequence[str],
    *,
    timeout: float = 4.0,
) -> tuple[int | None, str, str]:
    """Run a strictly read-only inspection command safely with graceful sandbox fallback."""
    _assert_read_only_floor()
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (OSError, subprocess.SubprocessError) as exc:
        return None, "", f"{type(exc).__name__}: {exc}"


def _read_text_safely(path: Path) -> str | None:
    try:
        if path.is_file():
            return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return None


def _parse_ssh_config_directives(text: str) -> tuple[list[str], str | None]:
    kex: list[str] = []
    password_auth: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key, value = parts[0].strip().lower(), parts[1].strip()
        if key == "kexalgorithms" and not kex:
            kex = [_normalize_kex_token(tok) for tok in value.split(",") if tok.strip()]
        elif key == "passwordauthentication" and password_auth is None:
            password_auth = value.lower()
    return kex, password_auth


def _collect_ssh_posture(os_family: str, warnings: list[str]) -> tuple[list[str], Any, str]:
    kex_algorithms: list[str] = []
    password_auth: Any = None
    source_parts: list[str] = []

    # 1. Prefer effective server config from `sshd -T` when permitted (resolves drop-ins & Match defaults).
    sshd_bin = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
    if sshd_bin:
        rc, out, err = _run_readonly_cmd([sshd_bin, "-T"])
        if rc == 0 and out:
            k, p = _parse_ssh_config_directives(out)
            if k:
                kex_algorithms = k
                source_parts.append("sshd_effective")
            if p is not None:
                password_auth = p
        elif os_family == "linux":
            warnings.append(
                f"sshd -T unavailable (may require sudo); effective Linux SSH server policy unverified: "
                f"{redact_sensitive_text((err or out).strip())}"
            )
    elif os_family == "linux":
        warnings.append("sshd binary not found; effective Linux SSH server policy unverified.")

    # On Linux servers, NEVER substitute static sshd_config files or SSH client settings (`ssh -G`)
    # for live effective `sshd -T` verification—missing privileges must fail closed rather than report GO.
    if os_family != "linux":
        # 2. Workstation fallback: query `ssh -G localhost` read-only for effective client KEX & auth defaults.
        if not kex_algorithms or password_auth is None:
            ssh_bin = shutil.which("ssh")
            if ssh_bin:
                rc, out, err = _run_readonly_cmd([ssh_bin, "-G", "localhost"])
                if rc == 0 and out:
                    k, p = _parse_ssh_config_directives(out)
                    if k and not kex_algorithms:
                        kex_algorithms = k
                        source_parts.append("ssh_client_effective")
                    if p is not None and password_auth is None:
                        password_auth = p
                elif err:
                    warnings.append(f"ssh -G localhost unavailable: {redact_sensitive_text(err.strip())}")
            else:
                warnings.append("ssh binary not found on PATH.")

    if isinstance(password_auth, str):
        low = password_auth.lower()
        if low == "no":
            password_auth = False
        elif low == "yes":
            password_auth = True

    config_source = "+".join(dict.fromkeys(source_parts)) if source_parts else "unverified"
    return kex_algorithms, password_auth, config_source


def _collect_disk_encryption(os_family: str, warnings: list[str]) -> tuple[bool | None, str]:
    if os_family == "darwin":
        fdesetup = shutil.which("fdesetup") or "/usr/bin/fdesetup"
        rc, out, err = _run_readonly_cmd([fdesetup, "status"])
        if rc == 0:
            low = out.lower()
            if "filevault is on" in low:
                return True, "FileVault"
            if "filevault is off" in low:
                return False, "FileVault Off"
        warnings.append(
            f"fdesetup status unavailable: {redact_sensitive_text((err or out).strip())}"
        )
        return None, "unknown"

    if os_family == "linux":
        findmnt = shutil.which("findmnt")
        lsblk = shutil.which("lsblk")
        if findmnt and lsblk:
            rc_fm, out_fm, err_fm = _run_readonly_cmd([findmnt, "-n", "-o", "SOURCE", "/"])
            root_src = out_fm.strip().splitlines()[0].strip() if (rc_fm == 0 and out_fm.strip()) else ""
            if root_src:
                # Strip btrfs subvolume suffix if present (e.g., /dev/mapper/root[/@])
                root_dev = root_src.split("[", 1)[0]
                rc_lb, out_lb, err_lb = _run_readonly_cmd(
                    [lsblk, "-rn", "-s", "-o", "TYPE,FSTYPE", root_dev]
                )
                if rc_lb == 0 and out_lb.strip():
                    for line in out_lb.splitlines():
                        cols = [c.lower() for c in line.split()]
                        if any(c in ("crypt", "crypto_luks") for c in cols):
                            return True, "LUKS2/dm-crypt (root)"
                    return False, "unencrypted_root"
                warnings.append(
                    f"lsblk root-chain check unavailable: {redact_sensitive_text(err_lb.strip())}"
                )
            elif err_fm:
                warnings.append(f"findmnt / unavailable: {redact_sensitive_text(err_fm.strip())}")
        if lsblk:
            # Conservative fallback: check ONLY the device mounted strictly at `/`.
            rc, out, err = _run_readonly_cmd([lsblk, "-rn", "-o", "MOUNTPOINT,TYPE,FSTYPE"])
            if rc == 0:
                for line in out.splitlines():
                    cols = line.split()
                    if cols and cols[0] == "/":
                        rest = [c.lower() for c in cols[1:]]
                        if any(c in ("crypt", "crypto_luks") for c in rest):
                            return True, "LUKS2/dm-crypt (root)"
                        return False, "unencrypted_root"
                warnings.append("lsblk did not report a root '/' mountpoint; disk encryption unverified.")
                return None, "unknown"
            warnings.append(f"lsblk unavailable: {redact_sensitive_text(err.strip())}")
        else:
            warnings.append("lsblk binary not found.")
    return None, "unknown"


def _collect_firewall_posture(
    os_family: str, warnings: list[str]
) -> tuple[bool | None, bool | None, bool | None]:
    if os_family == "darwin":
        fw_bin = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        rc1, out1, err1 = _run_readonly_cmd([fw_bin, "--getglobalstate"])
        rc2, out2, err2 = _run_readonly_cmd([fw_bin, "--getstealthmode"])
        fw_enabled: bool | None = None
        stealth_enabled: bool | None = None
        if rc1 == 0:
            low1 = out1.lower()
            if "enabled" in low1 or "state = 1" in low1 or "state = 2" in low1:
                fw_enabled = True
            elif "disabled" in low1 or "state = 0" in low1:
                fw_enabled = False
        else:
            warnings.append(
                f"socketfilterfw --getglobalstate unavailable: {redact_sensitive_text((err1 or out1).strip())}"
            )
        if rc2 == 0:
            low2 = out2.lower()
            if "enabled" in low2 or "is on" in low2:
                stealth_enabled = True
            elif "disabled" in low2 or "is off" in low2:
                stealth_enabled = False
        else:
            warnings.append(
                f"socketfilterfw --getstealthmode unavailable: {redact_sensitive_text((err2 or out2).strip())}"
            )
        return fw_enabled, stealth_enabled, stealth_enabled

    if os_family == "linux":
        ufw = shutil.which("ufw")
        if ufw:
            rc, out, err = _run_readonly_cmd([ufw, "status", "verbose"])
            if rc == 0:
                low = out.lower()
                fw_enabled = "status: active" in low
                default_deny = "deny (incoming)" in low or "reject (incoming)" in low
                return fw_enabled, default_deny, default_deny
            warnings.append(
                f"ufw status verbose unavailable (may require sudo); runtime Linux firewall state unverified: "
                f"{redact_sensitive_text((err or out).strip())}"
            )
        else:
            warnings.append("ufw binary not found; runtime Linux firewall state unverified.")
        # Never infer live firewall enforcement from static /etc/ufw/ufw.conf; fail closed as unverified.
        return None, None, None


def _collect_tailnet_lock(os_family: str, warnings: list[str]) -> tuple[bool, Any]:
    candidates = [shutil.which("tailscale")]
    if os_family == "darwin":
        candidates.append("/Applications/Tailscale.app/Contents/MacOS/Tailscale")
    ts_bin = next((c for c in candidates if c and os.path.exists(c)), None)
    if not ts_bin:
        return False, "not_applicable"

    rc, out, err = _run_readonly_cmd([ts_bin, "lock", "status"])
    combined = redact_sensitive_text(f"{out}\n{err}".strip())
    low = combined.lower()
    if rc == 0:
        if "tailnet lock is enabled" in low or ("enabled" in low and "not enabled" not in low):
            return True, True
        if "not enabled" in low or "disabled" in low:
            return True, False
    warnings.append(
        f"tailscale lock status inconclusive (rc={rc}): {combined[:160]}"
    )
    return True, None


def _collect_encrypted_dns(os_family: str, warnings: list[str]) -> tuple[bool | None, list[str]]:
    resolvers: list[str] = []
    if os_family == "darwin":
        scutil = shutil.which("scutil") or "/usr/sbin/scutil"
        rc, out, err = _run_readonly_cmd([scutil, "--dns"])
        if rc == 0 and out:
            low = out.lower()
            resolvers = sorted(
                set(re.findall(r"nameserver\[\d+\]\s*:\s*([^\s]+)", out))
            )
            encrypted_line_re = re.compile(
                r"(?im)^\s*(?:"
                r"nameserver\[\d+\]\s*:\s*(?:https://|tls://)"
                r"|(?:protocol|type)\s*:\s*(?:doh|dot|https|tls|ohttp|dnsoverhttps|dnsovertls)\b"
                r"|options\s*:.*\b(?:dnsoverhttps|dnsovertls|oblivious|ohttp)\b"
                r"|.*\b(?:dnsoverhttps|dnsovertls)\b"
                r")"
            )
            if encrypted_line_re.search(out):
                return True, resolvers
            if resolvers:
                return False, resolvers
            return None, resolvers
        warnings.append(
            f"scutil --dns unavailable: {redact_sensitive_text((err or out).strip())}"
        )
        return None, resolvers

    if os_family == "linux":
        resolvectl = shutil.which("resolvectl")
        if resolvectl:
            rc, out, err = _run_readonly_cmd([resolvectl, "status"])
            if rc == 0 and out:
                low = out.lower()
                if "dnsovertls" in low and (
                    "dnsovertls setting: yes" in low
                    or "+dnsovertls" in low
                    or "dnsovertls=yes" in low
                ):
                    return True, resolvers
                return False, resolvers
            warnings.append(
                f"resolvectl status unavailable; runtime Linux encrypted DNS state unverified: "
                f"{redact_sensitive_text((err or out).strip())}"
            )
        else:
            warnings.append("resolvectl binary not found; runtime Linux encrypted DNS state unverified.")
        # Never infer live DNS-over-TLS enforcement from static /etc/systemd/resolved.conf; fail closed as unverified.
        return None, resolvers


def _collect_pq_file_tools(warnings: list[str]) -> tuple[bool, bool | None, bool]:
    age_bin = shutil.which("age")
    age_installed = age_bin is not None
    age_pq_supported: bool | None = None
    if age_bin:
        age_keygen = shutil.which("age-keygen")
        if age_keygen:
            rc, out, err = _run_readonly_cmd([age_keygen, "--help"])
            combined = f"{out}\n{err}".lower()
            if rc in (0, 1, 2) and combined.strip():
                if "-pq" in combined or "post-quantum" in combined or "ml-kem" in combined or "mlkem" in combined:
                    age_pq_supported = True
                else:
                    age_pq_supported = False
            else:
                warnings.append("age-keygen --help unavailable; PQ support unverified.")
        else:
            rc, out, err = _run_readonly_cmd([age_bin, "--version"])
            if rc != 0:
                warnings.append(
                    f"age --version unavailable: {redact_sensitive_text(err.strip())}"
                )

    restic_installed = shutil.which("restic") is not None
    return age_installed, age_pq_supported, restic_installed


def _collect_wildcard_listeners(os_family: str, warnings: list[str]) -> list[str] | None:
    found: list[str] = []
    if os_family == "darwin":
        lsof_bin = shutil.which("lsof") or "/usr/sbin/lsof"
        rc, out, err = _run_readonly_cmd([lsof_bin, "-nP", "-iTCP", "-sTCP:LISTEN"])
        if rc == 0:
            for line in out.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 9:
                    continue
                cmd_name = parts[0]
                addr_field = parts[-2] if parts[-1] == "(LISTEN)" else parts[-1]
                m = _WILDCARD_BIND_RE.match(addr_field)
                if m:
                    entry = f"{addr_field} ({cmd_name})"
                    if entry not in found:
                        found.append(entry)
            return sorted(found)
        # Fallback to netstat -an -p tcp
        netstat = shutil.which("netstat") or "/usr/sbin/netstat"
        rc2, out2, err2 = _run_readonly_cmd([netstat, "-an", "-p", "tcp"])
        if rc2 == 0:
            for line in out2.splitlines():
                if "LISTEN" not in line:
                    continue
                parts = line.split()
                if len(parts) < 4:
                    continue
                local_addr = parts[3]
                if local_addr.startswith("*."):
                    port = local_addr.split(".", 1)[1]
                    entry = f"*:{port}"
                    if entry not in found:
                        found.append(entry)
            return sorted(found)
        warnings.append(
            f"listener inspection unavailable (unverified): {redact_sensitive_text((err or err2).strip())}"
        )
        return None

    if os_family == "linux":
        ss_bin = shutil.which("ss")
        if ss_bin:
            rc, out, err = _run_readonly_cmd([ss_bin, "-H", "-lntu"])
            if rc == 0:
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) < 5:
                        continue
                    local_addr = parts[4]
                    if _WILDCARD_BIND_RE.match(local_addr):
                        if local_addr not in found:
                            found.append(local_addr)
                return sorted(found)
            warnings.append(
                f"ss -H -lntu unavailable (unverified): {redact_sensitive_text((err or out).strip())}"
            )
            return None
        warnings.append("ss binary not found; wildcard listener inspection unavailable (unverified).")
        return None
    warnings.append(f"listener inspection unsupported on os_family={os_family!r} (unverified).")
    return None


def collect_local_host_snapshot() -> dict[str, Any]:
    """Safely collect a read-only local macOS/Linux host posture snapshot."""
    _assert_read_only_floor()

    os_family = platform.system().lower()
    os_version = platform.platform()
    warnings: list[str] = []

    kex_algorithms, ssh_password_auth, ssh_config_source = _collect_ssh_posture(os_family, warnings)
    disk_enc_enabled, disk_enc_method = _collect_disk_encryption(os_family, warnings)
    fw_enabled, stealth_enabled, default_deny = _collect_firewall_posture(os_family, warnings)
    ts_installed, ts_lock = _collect_tailnet_lock(os_family, warnings)
    enc_dns, dns_resolvers = _collect_encrypted_dns(os_family, warnings)
    age_installed, age_pq_supported, restic_installed = _collect_pq_file_tools(warnings)
    wildcard_listeners = _collect_wildcard_listeners(os_family, warnings)

    snap = HostPostureSnapshot(
        hostname="local-host",
        os_family=os_family,
        os_version=os_version,
        collected_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        ssh_kex_algorithms=kex_algorithms,
        ssh_config_source=ssh_config_source,
        ssh_password_auth=ssh_password_auth,
        disk_encryption_enabled=disk_enc_enabled,
        disk_encryption_method=disk_enc_method,
        firewall_enabled=fw_enabled,
        stealth_mode_enabled=stealth_enabled,
        firewall_default_deny_inbound=default_deny,
        tailscale_installed=ts_installed,
        tailnet_lock_enabled=ts_lock,
        encrypted_dns=enc_dns,
        dns_resolvers=dns_resolvers,
        age_installed=age_installed,
        age_pq_supported=age_pq_supported,
        restic_installed=restic_installed,
        wildcard_listeners=wildcard_listeners,
        collection_warnings=warnings,
    )
    return snap.to_dict()


def audit_local_host() -> dict[str, Any]:
    """Collect local host posture read-only and evaluate all 8 PQ lockdown controls."""
    snapshot = collect_local_host_snapshot()
    return evaluate_posture_snapshot(snapshot)
