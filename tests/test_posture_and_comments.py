"""Tests for December 2026 PQ Lockdown Posture Auditor and Authentic Public-Comment Helper."""

from __future__ import annotations

import json
import pytest

from sovereign_lab import comment_helper, contracts, posture_audit


def test_reference_hardened_posture_passes_all_controls() -> None:
    snap = posture_audit.reference_hardened_snapshot()
    report = posture_audit.evaluate_posture_snapshot(snap)
    assert report["verdict"] == "GO"
    assert report["destructive_host_changes_allowed"] is False
    assert report["passed_count"] == len(posture_audit.CHECK_NAMES)
    assert report["failed_checks"] == []
    assert report["remediation_commands"] == {}


@pytest.mark.parametrize(
    ("field_name", "bad_value", "expected_check"),
    [
        (
            "ssh_kex_algorithms",
            ["ecdh-sha2-nistp256", contracts.PREFERRED_PQ_SSH_KEX[0]],
            "ssh_pq_kex_first",
        ),
        ("ssh_password_auth", True, "ssh_password_auth_disabled"),
        ("disk_encryption_enabled", False, "full_disk_encryption"),
        ("firewall_enabled", False, "host_firewall_and_stealth"),
        ("stealth_mode_enabled", False, "host_firewall_and_stealth"),
        ("tailnet_lock_enabled", False, "tailnet_lock_enabled"),
        ("encrypted_dns", False, "encrypted_dns_enforced"),
        ("age_installed", False, "pq_file_crypto_tooling"),
        ("wildcard_listeners", ["*:5000", "*:7000"], "no_unexpected_wildcard_listeners"),
    ],
)
def test_each_posture_control_fails_closed_individually(
    field_name: str,
    bad_value: object,
    expected_check: str,
) -> None:
    snap = posture_audit.reference_hardened_snapshot()
    snap[field_name] = bad_value
    if field_name == "age_installed":
        snap["restic_installed"] = False
        snap["age_pq_supported"] = False
    report = posture_audit.evaluate_posture_snapshot(snap)
    assert report["verdict"] == "NO_GO"
    assert expected_check in report["failed_checks"]
    assert expected_check in report["remediation_commands"]
    assert len(report["remediation_commands"][expected_check]) > 0


def test_posture_auditor_redacts_secrets_and_custody_paths() -> None:
    snap = posture_audit.reference_hardened_snapshot()
    fake_tl = ("tl" + "pub:") + "0123456789abcdef0123456789abcdef"
    fake_nl = ("nl" + "priv:") + "fedcba9876543210fedcba9876543210"
    fake_dis = ("disablement-" + "secret:") + "abcdef0123456789abcdef0123456789"
    fake_age = ("AGE-SECRET-" + "KEY-") + "1FAKEKEYPAYLOAD000000000000"
    fake_age_pq = ("AGE-SECRET-" + "KEY-PQ-") + "1FAKEPQKEYPAYLOAD0000000000"
    fake_wg = ("Private" + "Key = ") + ("A" * 43) + "="
    fake_home = ("/Users/" + "exampleuser") + "/private-vault/data.csv"
    snap["notes"] = [
        f"node key {fake_tl} and {fake_nl} and {fake_dis}",
        f"age key {fake_age} and pq {fake_age_pq}",
        fake_wg,
        f"path {fake_home}",
    ]
    report = posture_audit.evaluate_posture_snapshot(snap)
    serialized = json.dumps(report)

    assert ("tl" + "pub:") not in serialized
    assert ("nl" + "priv:") not in serialized
    assert ("disablement-" + "secret:") not in serialized
    assert ("AGE-SECRET-" + "KEY-") not in serialized
    assert "FAKEPQKEYPAYLOAD" not in serialized
    assert ("A" * 43) not in serialized
    assert ("/Users/" + "exampleuser") not in serialized
    assert "[REDACTED_TAILNET_LOCK_KEY]" in serialized
    assert "[REDACTED_AGE_SECRET_KEY]" in serialized
    assert "[REDACTED_WG_PRIVATE_KEY]" in serialized
    assert "[REDACTED_HOME]" in serialized


def test_posture_auditor_rejects_ssh_removal_modifier_and_invalid_not_applicable() -> None:
    # Differential `-mlkem...` modifier removes PQ KEX and MUST fail closed!
    snap_mod = posture_audit.reference_hardened_snapshot()
    snap_mod["ssh_kex_algorithms"] = ["-mlkem768x25519-sha256", "ecdh-sha2-nistp256"]
    rep_mod = posture_audit.evaluate_posture_snapshot(snap_mod)
    assert rep_mod["verdict"] == "NO_GO"
    assert "ssh_pq_kex_first" in rep_mod["failed_checks"]

    # Tailscale installed + tailnet_lock_enabled='not_applicable' MUST fail closed!
    snap_ts = posture_audit.reference_hardened_snapshot()
    snap_ts["tailscale_installed"] = True
    snap_ts["tailnet_lock_enabled"] = "not_applicable"
    rep_ts = posture_audit.evaluate_posture_snapshot(snap_ts)
    assert rep_ts["verdict"] == "NO_GO"
    assert "tailnet_lock_enabled" in rep_ts["failed_checks"]

    # Unknown age_pq_supported without restic MUST fail closed!
    snap_age = posture_audit.reference_hardened_snapshot()
    snap_age["age_installed"] = True
    snap_age["age_pq_supported"] = None
    snap_age["restic_installed"] = False
    rep_age = posture_audit.evaluate_posture_snapshot(snap_age)
    assert rep_age["verdict"] == "NO_GO"
    assert "pq_file_crypto_tooling" in rep_age["failed_checks"]


def test_live_local_posture_collector_is_read_only_and_well_formed() -> None:
    report = posture_audit.audit_local_host()
    assert report["verdict"] in ("GO", "NO_GO")
    assert report["destructive_host_changes_allowed"] is False
    assert report["total_checks"] == len(posture_audit.CHECK_NAMES)
    serialized = json.dumps(report)
    assert ("tl" + "pub:") not in serialized
    assert ("AGE-SECRET-" + "KEY-") not in serialized


def test_authentic_comment_validation_and_markdown_rendering() -> None:
    original_body = (
        "I operate regional community broadband networks and self-hosted software infrastructure in "
        "Canada. Reliable end-to-end encryption protects our operational telemetry, billing records, "
        "and diagnostic tools against ransomware groups and foreign state intrusions. Expanding "
        "provider-side lawful access portals alongside six-month metadata lakes creates concentrated "
        "targets that small Canadian teams cannot safely defend during the urgent post-quantum "
        "migration window. Regulations published in Canada Gazette Part I should require an "
        "independent cryptographic kill-switch, protect zero-knowledge encryption under section "
        "two four, exempt small regional operators, and mandate transparent annual breach reporting."
    )
    rendered = comment_helper.render_submission_markdown(
        author_name="Taylor Vance",
        role_context="Canadian network operator and systems engineer",
        body=original_body,
        statutory_factors=["technical_feasibility", "cybersecurity_impact"],
        target="gazette_part_1",
    )
    assert rendered["verdict"] == "GO"
    assert rendered["automated_submissions_allowed"] is False
    assert rendered["markdown"] is not None
    assert "Taylor Vance" in rendered["markdown"]
    assert comment_helper.GAZETTE_PART_1_URL in rendered["markdown"]


def test_authentic_comment_rejects_short_bot_boilerplate_and_duplicate() -> None:
    assert contracts.AUTOMATED_SUBMISSIONS_ALLOWED is False

    # Too short
    short_res = comment_helper.validate_authentic_comment(
        author_name="Taylor Vance",
        role_context="Canadian network operator",
        body="Please do not weaken encryption under Bill C-22 regulations.",
    )
    assert short_res["verdict"] == "NO_GO"
    assert "INSUFFICIENT_ORIGINAL_WORDS" in short_res["errors"]

    # Bot / placeholder author
    bot_res = comment_helper.validate_authentic_comment(
        author_name="user123",
        role_context="Canadian network operator",
        body=comment_helper.BUILT_IN_REFERENCE_TEMPLATES["privacy_impact"],
    )
    assert bot_res["verdict"] == "NO_GO"
    assert "INVALID_AUTHOR_NAME" in bot_res["errors"]
    assert "BOILERPLATE_DETECTED" in bot_res["errors"]

    # Built-in reference template copied verbatim
    tpl_res = comment_helper.validate_authentic_comment(
        author_name="Taylor Vance",
        role_context="Canadian network operator",
        body=comment_helper.BUILT_IN_REFERENCE_TEMPLATES["compliance_cost"],
    )
    assert tpl_res["verdict"] == "NO_GO"
    assert "BOILERPLATE_DETECTED" in tpl_res["errors"]

    # Duplicate prior submission
    original = (
        "As a Canadian software maintainer working on industrial telemetry, I am concerned about "
        "how mandatory provider access gateways affect system resilience across small enterprises. "
        "After major telecom intrusions showed lawful-intercept modules are prime intelligence "
        "targets, forcing domestic providers to retain six months of detailed communications logs "
        "amplifies breach severity for ordinary citizens. Draft regulations should clearly protect "
        "post-quantum end-to-end encryption, publish full compliance cost estimates, and mandate "
        "hardware-enforced shutoff safeguards with verifiable external audit transparency."
    )
    dup_res = comment_helper.validate_authentic_comment(
        author_name="Taylor Vance",
        role_context="Canadian software maintainer",
        body=original,
        prior_submissions=[original],
    )
    assert dup_res["verdict"] == "NO_GO"
    assert "BOILERPLATE_DETECTED" in dup_res["errors"]
    assert dup_res["metrics"]["max_prior_similarity"] > contracts.COMMENT_MAX_BOILERPLATE_SIMILARITY
    assert any("prior submission" in detail for detail in dup_res["error_details"])

    # Padding evasion: pasting a full reference template plus 140 extra unique words MUST still fail!
    padding_words = " ".join(f"extraword{i}" for i in range(140))
    padded_boilerplate = (
        comment_helper.BUILT_IN_REFERENCE_TEMPLATES["cybersecurity_impact"]
        + " "
        + padding_words
    )
    padded_res = comment_helper.validate_authentic_comment(
        author_name="Taylor Vance",
        role_context="Canadian network operator",
        body=padded_boilerplate,
    )
    assert padded_res["verdict"] == "NO_GO"
    assert "BOILERPLATE_DETECTED" in padded_res["errors"]

    # French-Canadian accented text + real surname 'Jan Bot' must be accepted cleanly
    french_body = (
        "Comme ingénieur québécois responsable d'une petite entreprise technologique et de ses réseaux "
        "privés, je m'inquiète des répercussions concrètes des règlements envisagés sur la sécurité "
        "des données opérationnelles. Le chiffrement de bout en bout protège nos systèmes contre "
        "les rançongiciels et les intrusions étrangères. Exiger des passerelles centralisées et "
        "une conservation de six mois des métadonnées accroît les coûts de conformité et la surface "
        "d'attaque des petits opérateurs canadiens durant la transition post-quantique urgente."
    )
    fr_res = comment_helper.validate_authentic_comment(
        author_name="Jan Bot",
        role_context="Ingénieur québécois indépendant",
        body=french_body,
        statutory_factors=["cybersecurity_impact"],
    )
    assert fr_res["verdict"] == "GO"
    assert fr_res["metrics"]["word_count"] >= contracts.COMMENT_MIN_ORIGINAL_WORDS
