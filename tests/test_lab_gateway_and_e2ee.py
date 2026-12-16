"""Unit & architectural tests for Mock Lawful-Access Gateway vs. Zero-Knowledge E2EE Lab."""

from __future__ import annotations

from dataclasses import replace
import pytest

from sovereign_lab import contracts
from sovereign_lab.lab_runner import generate_synthetic_workload, run_comparative_lab
from sovereign_lab.mock_gateway import (
    LabBoundaryError,
    MockLawfulAccessGateway,
    validate_loopback_bind,
)
from sovereign_lab.zk_e2ee import (
    PEDAGOGICAL_LAB_CIPHER_ONLY,
    SEALED_ENVELOPE_PAD_BYTES,
    EndpointIdentity,
    TamperError,
    ZeroKnowledgeRelayServer,
    open_message,
    seal_message,
)


def test_loopback_bind_allowlist_and_fail_closed() -> None:
    assert validate_loopback_bind("127.0.0.1") == "127.0.0.1"
    assert validate_loopback_bind("::1") == "::1"

    for forbidden in ("0.0.0.0", "::", "198.51.100.10", "203.0.113.1", "example.com", "localhost", ""):
        with pytest.raises(LabBoundaryError) as exc_info:
            validate_loopback_bind(forbidden)
        assert exc_info.value.error_code == "LAB_BOUNDARY_VIOLATION"

    with pytest.raises(LabBoundaryError):
        MockLawfulAccessGateway(bind_host="0.0.0.0")
    with pytest.raises(LabBoundaryError):
        ZeroKnowledgeRelayServer(bind_host="0.0.0.0")
    with pytest.raises(LabBoundaryError):
        run_comparative_lab(bind_host="0.0.0.0")


def test_mock_gateway_reproduces_all_four_failure_modes() -> None:
    workload = generate_synthetic_workload(seed=20261216, num_users=12, num_messages=60)
    gw = MockLawfulAccessGateway(bind_host="127.0.0.1", retention_days=contracts.METADATA_RETENTION_DAYS)
    for user in workload["users"]:
        gw.register_user(user["user_id"], tenant_group=user["tenant_group"])
    gw.authorize_order(
        order_id="ORD-TEST-001",
        target_user_id=workload["users"][0]["user_id"],
        scope="live_intercept_and_180d_metadata",
    )
    for msg in workload["messages"]:
        gw.ingest_message(
            message_id=msg["message_id"],
            sender=msg["sender"],
            recipient=msg["recipient"],
            plaintext=msg["plaintext"],
            timestamp_utc=msg["timestamp_utc"],
            cell_or_ip_tag=msg["cell_or_ip_tag"],
            session_id=msg["session_id"],
            tenant_group=msg["tenant_group"],
        )

    blast = gw.simulate_centralized_blast_radius()
    assert blast["demonstrated"] is True
    assert blast["blast_radius_ratio"] == 1.0
    assert blast["exposed_users"] == 12
    assert blast["exposed_metadata_records"] == 60
    assert blast["exposed_plaintext_bytes"] == workload["total_plaintext_bytes"]

    drift = gw.simulate_software_config_drift()
    assert drift["demonstrated"] is True
    assert drift["drift_undetected"] is True
    assert drift["static_compliance_reports_compliant"] is True
    assert drift["unauthorized_captures"] > 0
    assert drift["unauthorized_users_count"] > 0

    no_off = gw.simulate_no_off_switch_persistence()
    assert no_off["demonstrated"] is True
    assert no_off["kill_switch_present"] is False
    assert no_off["local_emergency_shutoff_succeeded"] is False
    assert no_off["residual_exfil_events"] > 0
    assert no_off["residual_exfil_bytes"] > 0

    audit_gap = gw.simulate_audit_visibility_gap()
    assert audit_gap["demonstrated"] is True
    assert audit_gap["silent_read_possible"] is True
    assert audit_gap["audit_entries_before"] == audit_gap["audit_entries_after_silent_read"]
    assert audit_gap["records_read_silently"] == 60
    assert audit_gap["client_notified"] is False


def test_mock_gateway_controls_flip_demonstrated_false_and_empty_store_zero_exfil() -> None:
    # Empty store must not manufacture residual exfiltration events
    empty_gw = MockLawfulAccessGateway(bind_host="127.0.0.1")
    empty_res = empty_gw.simulate_no_off_switch_persistence()
    assert empty_res["residual_exfil_events"] == 0
    assert empty_res["demonstrated"] is False

    # Hardened controls genuinely mitigate each failure mode (proves model is non-tautological)
    workload = generate_synthetic_workload(seed=20261216, num_users=12, num_messages=60)
    hardened_gw = MockLawfulAccessGateway(
        bind_host="127.0.0.1",
        compartmentalized_per_user_keys=True,
        runtime_drift_guard_enabled=True,
        hardware_kill_switch_enabled=True,
        external_transparency_log_enabled=True,
    )
    for user in workload["users"]:
        hardened_gw.register_user(user["user_id"], tenant_group=user["tenant_group"])
    hardened_gw.authorize_order(
        order_id="ORD-HARD-001",
        target_user_id=workload["users"][0]["user_id"],
    )
    for msg in workload["messages"]:
        hardened_gw.ingest_message(
            message_id=msg["message_id"],
            sender=msg["sender"],
            recipient=msg["recipient"],
            plaintext=msg["plaintext"],
            timestamp_utc=msg["timestamp_utc"],
            cell_or_ip_tag=msg["cell_or_ip_tag"],
            session_id=msg["session_id"],
            tenant_group=msg["tenant_group"],
        )

    blast = hardened_gw.simulate_centralized_blast_radius()
    assert blast["demonstrated"] is False
    assert blast["blast_radius_ratio"] < 1.0
    assert blast["exposed_users"] == 1

    drift = hardened_gw.simulate_software_config_drift()
    assert drift["demonstrated"] is False
    assert drift["compliant"] is False
    assert drift["drift_undetected"] is False

    kill = hardened_gw.simulate_no_off_switch_persistence()
    assert kill["demonstrated"] is False
    assert kill["kill_switch_present"] is True
    assert kill["local_emergency_shutoff_succeeded"] is True
    assert kill["residual_exfil_events"] == 0

    audit = hardened_gw.simulate_audit_visibility_gap()
    assert audit["demonstrated"] is False
    assert audit["silent_read_possible"] is False
    assert audit["external_transparency_verified"] is True
    assert audit["client_notified"] is True


def test_zk_e2ee_roundtrip_sealed_sender_uniform_padding_and_tamper_rejection() -> None:
    assert PEDAGOGICAL_LAB_CIPHER_ONLY is True
    assert SEALED_ENVELOPE_PAD_BYTES == 512

    alice = EndpointIdentity.generate("syn_alice", seed_material=b"alice-seed-01")
    bob = EndpointIdentity.generate("syn_bob", seed_material=b"bob-seed-02")
    eve = EndpointIdentity.generate("syn_eve", seed_material=b"eve-seed-03")
    directory = {
        alice.user_id: alice.public_bundle(),
        bob.user_id: bob.public_bundle(),
    }

    short_marker = "SYNTHETIC_SECRET_MARKER_94827"
    short_env = seal_message(
        alice,
        bob.public_bundle(),
        short_marker,
        message_id="m1",
        timestamp_utc="2026-12-16T12:00:00Z",
        seed_material=b"msg-1",
    )
    long_env = seal_message(
        alice,
        bob.public_bundle(),
        "A much longer synthetic payload designed to prove uniform 512-byte sealed-sender envelope padding.",
        message_id="m2",
        timestamp_utc="2026-12-16T12:01:00Z",
        seed_material=b"msg-2",
    )

    assert len(short_env.ciphertext) == SEALED_ENVELOPE_PAD_BYTES
    assert len(long_env.ciphertext) == SEALED_ENVELOPE_PAD_BYTES
    assert short_env.wire_size_bytes == long_env.wire_size_bytes

    server_record = short_env.to_server_record()
    assert "syn_alice" not in str(server_record)
    assert "syn_bob" not in str(server_record)
    assert short_marker not in str(server_record)

    opened = open_message(bob, short_env, sender_directory=directory)
    assert opened.plaintext == short_marker
    assert opened.sender_id == "syn_alice"
    assert opened.sender_authenticated is True

    # Unauthorized third party (or compromised relay) cannot decrypt
    with pytest.raises(TamperError) as wrong_key_exc:
        open_message(eve, short_env, sender_directory=directory)
    assert wrong_key_exc.value.error_code == "TAMPER_REJECTED"

    # 1-byte mutation in ciphertext, nonce, AAD, MAC, and ephemeral public key must each fail closed
    def _flip_first_byte(raw: bytes) -> bytes:
        mutated = bytearray(raw)
        mutated[0] ^= 0x01
        return bytes(mutated)

    for field_name in ("ciphertext", "nonce", "aad", "mac"):
        tampered = replace(short_env, **{field_name: _flip_first_byte(getattr(short_env, field_name))})
        with pytest.raises(TamperError) as tamper_exc:
            open_message(bob, tampered, sender_directory=directory)
        assert tamper_exc.value.error_code == "TAMPER_REJECTED"

    eph_tampered = replace(
        short_env,
        ephemeral_pub_hex=_flip_first_byte(bytes.fromhex(short_env.ephemeral_pub_hex)).hex(),
    )
    with pytest.raises(TamperError) as eph_exc:
        open_message(bob, eph_tampered, sender_directory=directory)
    assert eph_exc.value.error_code == "TAMPER_REJECTED"


def test_comparative_lab_is_deterministic_and_proves_asymmetry() -> None:
    run_1 = run_comparative_lab(seed=20261216)
    run_2 = run_comparative_lab(seed=20261216)

    assert run_1 == run_2
    assert run_1["verdict"] == "GO"
    assert run_1["gate_contract_sha256"] == contracts.gate_contract_sha256()

    gw = run_1["gateway_results"]
    zk = run_1["zk_e2ee_results"]

    assert gw["all_four_failure_modes_demonstrated"] is True
    assert gw["centralized_blast_radius"]["blast_radius_ratio"] == 1.0
    assert gw["software_config_drift"]["drift_undetected"] is True
    assert gw["no_off_switch_persistence"]["residual_exfil_events"] > 0
    assert gw["audit_visibility_gap"]["silent_read_possible"] is True

    assert zk["plaintext_recovered_bytes"] == 0
    assert zk["order_plaintext_recovered_bytes"] == 0
    assert zk["sender_exposed"] is False
    assert zk["all_envelopes_uniform_size"] is True
    assert zk["tamper_rejected"] is True
    assert zk["roundtrip_verified_messages"] == contracts.DEFAULT_SIM_MESSAGES
