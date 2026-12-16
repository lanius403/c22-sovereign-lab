"""Comparative Lab Runner: Isolated Mock Lawful-Access Gateway vs. Zero-Knowledge E2EE.

Runs the exact same deterministic synthetic workload (zero real PII, strictly loopback
isolation) through both:
  1. `MockLawfulAccessGateway` (centralized Part 2 SAAIA-style mediation plane, all 4
     architectural failure modes: blast radius, software/config drift, no-off-switch
     residual exfiltration, and server-local audit visibility gap).
  2. `ZeroKnowledgeRelayServer` (blind ciphertext relay with sealed-sender 512-byte
     padded Encrypt-then-MAC envelopes, full server compromise, provider-level order,
     and 1-byte active tamper probes).

Pure Python 3.9+ standard library only.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import random
from typing import Any

from sovereign_lab import contracts
from sovereign_lab.mock_gateway import (
    LabBoundaryError,
    MockLawfulAccessGateway,
    validate_loopback_bind,
)
from sovereign_lab.zk_e2ee import (
    EndpointIdentity,
    ZeroKnowledgeRelayServer,
)

_TENANT_GROUPS: tuple[str, ...] = ("tenant_north", "tenant_central", "tenant_west")

_SYNTHETIC_TEMPLATES: tuple[str, ...] = (
    "Synthetic status ping {seq}: node telemetry nominal.",
    "Synthetic maintenance note {seq}: scheduled routing review at window {slot} UTC.",
    "Synthetic architecture check {seq}: comparing centralized mediation exposure against client-held zero-knowledge envelopes over synthetic session {sess}.",
    "Synthetic lab dispatch {seq}: verifying 180-day metadata retention horizon and uniform 512-byte padded ciphertext opacity across variable message sizes ({slot}).",
)

_BASE_EPOCH_UTC: datetime = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)


def generate_synthetic_workload(
    seed: int = 20261216,
    num_users: int = contracts.DEFAULT_SIM_USERS,
    num_messages: int = contracts.DEFAULT_SIM_MESSAGES,
) -> dict[str, Any]:
    """Generate a 100% deterministic, synthetic multi-user communications workload.

    Contains zero real PII, zero real network addresses (uses RFC 5737 TEST-NET-2
    `198.51.100.x` documentation tags), and variable plaintext lengths to exercise
    fixed-size sealed-sender padding genuinely.
    """
    if num_users < 2:
        raise ValueError("num_users must be >= 2")
    if num_messages < 1:
        raise ValueError("num_messages must be >= 1")

    rng = random.Random(seed)
    users: list[dict[str, str]] = [
        {
            "user_id": f"syn_user_{idx:03d}",
            "tenant_group": _TENANT_GROUPS[idx % len(_TENANT_GROUPS)],
        }
        for idx in range(num_users)
    ]

    messages: list[dict[str, Any]] = []
    plaintext_lengths: set[int] = set()
    total_plaintext_bytes = 0

    for idx in range(num_messages):
        # Ensure every user participates early, then mix deterministically via PRNG
        if idx < num_users:
            sender_idx = idx
            recipient_idx = (idx + 1) % num_users
        else:
            sender_idx = rng.randrange(num_users)
            recipient_idx = rng.randrange(num_users - 1)
            if recipient_idx >= sender_idx:
                recipient_idx += 1

        sender = users[sender_idx]
        recipient = users[recipient_idx]

        # Distribute timestamps across the 180-day retention window
        day_offset = int((idx * (contracts.METADATA_RETENTION_DAYS - 1)) / max(1, num_messages - 1))
        minute_offset = rng.randrange(0, 24 * 60)
        msg_dt = _BASE_EPOCH_UTC - timedelta(days=(contracts.METADATA_RETENTION_DAYS - 1 - day_offset), minutes=minute_offset)
        timestamp_utc = msg_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        session_id = f"sess-{seed % 10000:04d}-{idx // 3:04d}"
        cell_idx = (sender_idx + idx) % 16 + 1
        ip_last_octet = (sender_idx * 7 + idx) % 200 + 10
        cell_or_ip_tag = f"cell-sim-{cell_idx:02d}/198.51.100.{ip_last_octet}"

        template = _SYNTHETIC_TEMPLATES[idx % len(_SYNTHETIC_TEMPLATES)]
        plaintext = template.format(
            seq=f"{idx:04d}",
            slot=f"W{(idx % 12) + 1:02d}",
            sess=session_id,
        )
        payload_bytes = len(plaintext.encode("utf-8"))
        plaintext_lengths.add(payload_bytes)
        total_plaintext_bytes += payload_bytes

        messages.append(
            {
                "message_id": f"msg-{idx:04d}",
                "session_id": session_id,
                "sender": sender["user_id"],
                "recipient": recipient["user_id"],
                "tenant_group": sender["tenant_group"],
                "timestamp_utc": timestamp_utc,
                "cell_or_ip_tag": cell_or_ip_tag,
                "plaintext": plaintext,
                "payload_bytes": payload_bytes,
            }
        )

    canonical_bytes = json.dumps(
        {"seed": seed, "users": users, "messages": messages},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    workload_sha256 = hashlib.sha256(canonical_bytes).hexdigest()

    return {
        "seed": seed,
        "num_users": num_users,
        "num_messages": num_messages,
        "users": users,
        "messages": messages,
        "total_plaintext_bytes": total_plaintext_bytes,
        "distinct_plaintext_lengths": len(plaintext_lengths),
        "min_plaintext_bytes": min(plaintext_lengths),
        "max_plaintext_bytes": max(plaintext_lengths),
        "workload_sha256": workload_sha256,
    }


def run_comparative_lab(
    seed: int = 20261216,
    num_users: int = contracts.DEFAULT_SIM_USERS,
    num_messages: int = contracts.DEFAULT_SIM_MESSAGES,
    bind_host: str = "127.0.0.1",
) -> dict[str, Any]:
    """Run the isolated side-by-side Mock Lawful-Access Gateway vs. ZK-E2EE comparative lab.

    Validates `bind_host` fail-closed via `validate_loopback_bind` (Gate S1), generates a
    deterministic synthetic workload, executes both architectures on the exact same
    workload, and emits a canonical JSON-serializable comparative receipt.
    """
    validated_host = validate_loopback_bind(bind_host)
    workload = generate_synthetic_workload(
        seed=seed,
        num_users=num_users,
        num_messages=num_messages,
    )

    users = workload["users"]
    messages = workload["messages"]
    target_user_id = str(users[0]["user_id"])

    # --- Architecture 1: Mock Lawful-Access Gateway (centralized mediation plane) ---
    gateway = MockLawfulAccessGateway(
        bind_host=validated_host,
        retention_days=contracts.METADATA_RETENTION_DAYS,
    )
    for user in users:
        gateway.register_user(user["user_id"], tenant_group=user["tenant_group"])

    order = gateway.authorize_order(
        order_id="ORD-SIM-2026-001",
        target_user_id=target_user_id,
        scope="live_intercept_and_180d_metadata",
        issued_by="mock_judicial_authority",
        issued_at_utc="2026-06-20T00:00:00Z",
    )

    for msg in messages:
        gateway.ingest_message(
            message_id=msg["message_id"],
            sender=msg["sender"],
            recipient=msg["recipient"],
            plaintext=msg["plaintext"],
            timestamp_utc=msg["timestamp_utc"],
            cell_or_ip_tag=msg["cell_or_ip_tag"],
            session_id=msg["session_id"],
            tenant_group=msg["tenant_group"],
        )

    blast_radius = gateway.simulate_centralized_blast_radius()
    config_drift = gateway.simulate_software_config_drift()
    no_off_switch = gateway.simulate_no_off_switch_persistence()
    audit_gap = gateway.simulate_audit_visibility_gap()

    all_four_failure_modes_demonstrated = bool(
        blast_radius["demonstrated"]
        and config_drift["demonstrated"]
        and no_off_switch["demonstrated"]
        and audit_gap["demonstrated"]
    )

    gateway_results: dict[str, Any] = {
        "provider_id": gateway.provider_id,
        "bind_host": gateway.bind_host,
        "metadata_retention_days": gateway.retention_days,
        "total_users": len(users),
        "total_messages": len(messages),
        "total_plaintext_bytes": workload["total_plaintext_bytes"],
        "authorized_order": {
            "order_id": order.order_id,
            "target_user_id": order.target_user_id,
            "scope": order.scope,
            "issued_by": order.issued_by,
        },
        "active_tap_captures": len(gateway.active_tap_queue),
        "centralized_blast_radius": blast_radius,
        "software_config_drift": config_drift,
        "no_off_switch_persistence": no_off_switch,
        "audit_visibility_gap": audit_gap,
        "all_four_failure_modes_demonstrated": all_four_failure_modes_demonstrated,
    }

    # --- Architecture 2: Zero-Knowledge E2EE Reference Relay (identical workload) ---
    identities: dict[str, EndpointIdentity] = {}
    for user in users:
        uid = str(user["user_id"])
        id_seed = hashlib.sha256(f"wc22-lab-id|{seed}|{uid}".encode("utf-8")).digest()
        identities[uid] = EndpointIdentity.generate(uid, seed_material=id_seed)

    relay = ZeroKnowledgeRelayServer(bind_host=validated_host)
    zk_e2ee_results = relay.simulate_server_compromise_and_order(
        identities=identities,
        messages=messages,
        order_target_user_id=target_user_id,
        seed=seed,
    )

    # --- Side-by-Side Empirical Comparison ---
    side_by_side_comparison: dict[str, Any] = {
        "workload_identical_sha256": workload["workload_sha256"],
        "compromise_blast_radius_plaintext_ratio": {
            "mock_lawful_access_gateway": blast_radius["plaintext_exposure_ratio"],
            "zero_knowledge_e2ee_relay": zk_e2ee_results["compromised_blast_radius_plaintext_ratio"],
        },
        "compromise_exposed_plaintext_bytes": {
            "mock_lawful_access_gateway": blast_radius["exposed_plaintext_bytes"],
            "zero_knowledge_e2ee_relay": zk_e2ee_results["plaintext_recovered_bytes"],
        },
        "compromise_exposed_users": {
            "mock_lawful_access_gateway": blast_radius["exposed_users"],
            "zero_knowledge_e2ee_relay": 0 if not zk_e2ee_results["sender_exposed"] else len(users),
        },
        "metadata_social_graph_retention_days": {
            "mock_lawful_access_gateway": gateway.retention_days,
            "zero_knowledge_e2ee_relay": zk_e2ee_results["social_graph_retained_days"],
        },
        "sender_identity_visible_to_server": {
            "mock_lawful_access_gateway": True,
            "zero_knowledge_e2ee_relay": zk_e2ee_results["sender_exposed"],
        },
        "message_length_visible_to_server": {
            "mock_lawful_access_gateway": True,
            "zero_knowledge_e2ee_relay": not zk_e2ee_results["all_envelopes_uniform_size"],
            "input_distinct_plaintext_lengths": workload["distinct_plaintext_lengths"],
            "zk_uniform_ciphertext_bytes": zk_e2ee_results["envelope_ciphertext_bytes"],
        },
        "silent_config_drift_widens_capture": {
            "mock_lawful_access_gateway": config_drift["drift_undetected"],
            "gateway_unauthorized_captures": config_drift["unauthorized_captures"],
            "zero_knowledge_e2ee_relay_plaintext_exposure": zk_e2ee_results["plaintext_recovered_bytes"],
            "measurement_scope": "drift_simulated_on_mediation_gateway_only; relay_holds_zero_plaintext",
        },
        "residual_exfiltration_without_kill_switch": {
            "mock_lawful_access_gateway": no_off_switch["residual_exfil_events"] > 0,
            "gateway_residual_exfil_events": no_off_switch["residual_exfil_events"],
            "zero_knowledge_e2ee_relay_order_plaintext_bytes": zk_e2ee_results["order_plaintext_recovered_bytes"],
            "measurement_scope": "takedown_delay_modeled_on_gateway_only; relay_cannot_decrypt_stored_envelopes",
        },
        "silent_unlogged_plaintext_read_possible": {
            "mock_lawful_access_gateway": audit_gap["silent_read_possible"],
            "zero_knowledge_e2ee_relay_plaintext_recovered_bytes": zk_e2ee_results["plaintext_recovered_bytes"],
            "measurement_scope": "direct_store_read_yields_plaintext_on_gateway_and_zero_plaintext_on_relay",
        },
        "integrity_and_transparency_verification": {
            "gateway_external_transparency_verified": audit_gap["external_transparency_verified"],
            "e2ee_1byte_tamper_fail_closed_verified": zk_e2ee_results["tamper_rejected"],
        },
        "production_pq_binding": list(zk_e2ee_results["production_pq_binding"]),
    }

    # --- Gate S1, S2, S3 Verdict ---
    s1_ok = bool(
        contracts.LOCAL_LAB_ONLY
        and (not contracts.EXTERNAL_TARGETS_ALLOWED)
        and validated_host in contracts.LOOPBACK_BIND_HOSTS
    )
    s2_ok = bool(
        all_four_failure_modes_demonstrated
        and blast_radius["blast_radius_ratio"] == 1.0
        and blast_radius["exposed_users"] == blast_radius["total_users"]
        and blast_radius["exposed_metadata_records"] == blast_radius["total_records"]
        and blast_radius["exposed_plaintext_bytes"] > 0
        and config_drift["drift_undetected"] is True
        and config_drift["unauthorized_captures"] > 0
        and no_off_switch["residual_exfil_events"] > 0
        and no_off_switch["kill_switch_present"] is False
        and audit_gap["silent_read_possible"] is True
        and audit_gap["external_transparency_verified"] is False
    )
    s3_ok = bool(
        zk_e2ee_results["pedagogical_lab_cipher_only"] is True
        and zk_e2ee_results["sealed_envelope_pad_bytes"] == contracts.SEALED_ENVELOPE_PAD_BYTES
        and zk_e2ee_results["plaintext_recovered_bytes"] == 0
        and zk_e2ee_results["sender_exposed"] is False
        and zk_e2ee_results["all_envelopes_uniform_size"] is True
        and zk_e2ee_results["tamper_rejected"] is True
        and zk_e2ee_results["compromised_blast_radius_plaintext_ratio"] == 0.0
        and zk_e2ee_results["roundtrip_verified_messages"] == len(messages)
    )

    verdict = "GO" if (s1_ok and s2_ok and s3_ok) else "NO_GO"

    return {
        "schema_version": contracts.SCHEMA_VERSION,
        "gate_contract_sha256": contracts.gate_contract_sha256(),
        "verdict": verdict,
        "bind_host": validated_host,
        "local_lab_only": contracts.LOCAL_LAB_ONLY,
        "external_targets_allowed": contracts.EXTERNAL_TARGETS_ALLOWED,
        "workload": {
            "seed": workload["seed"],
            "num_users": workload["num_users"],
            "num_messages": workload["num_messages"],
            "total_plaintext_bytes": workload["total_plaintext_bytes"],
            "distinct_plaintext_lengths": workload["distinct_plaintext_lengths"],
            "min_plaintext_bytes": workload["min_plaintext_bytes"],
            "max_plaintext_bytes": workload["max_plaintext_bytes"],
            "workload_sha256": workload["workload_sha256"],
        },
        "gateway_results": gateway_results,
        "zk_e2ee_results": zk_e2ee_results,
        "side_by_side_comparison": side_by_side_comparison,
    }


__all__ = [
    "LabBoundaryError",
    "generate_synthetic_workload",
    "run_comparative_lab",
    "validate_loopback_bind",
]
