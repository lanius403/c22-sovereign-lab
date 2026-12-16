"""Isolated own-hardware Mock Lawful-Access Gateway (SAAIA Part 2 mediation model).

Pure Python 3.9+ standard library only. Strictly enforces loopback-only isolation
(`LOCAL_LAB_ONLY == True`, `EXTERNAL_TARGETS_ALLOWED == False`, loopback allowlist
`127.0.0.1` / `::1`) and runs exclusively on synthetic fixtures to reproduce four
architectural failure modes of centralized lawful-access mediation planes:

1. Centralized blast radius (`simulate_centralized_blast_radius`)
2. Silent software/config drift (`simulate_software_config_drift`)
3. No-off-switch residual exfiltration (`simulate_no_off_switch_persistence`)
4. Server-local audit visibility gap (`simulate_audit_visibility_gap`)
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import http.server
import json
import socket
import threading
from typing import Any

from sovereign_lab import contracts


class LabBoundaryError(ValueError):
    """Raised fail-closed when any operation violates the isolated local-lab boundary."""

    error_code: str = "LAB_BOUNDARY_VIOLATION"

    def __init__(self, message: str = "LAB_BOUNDARY_VIOLATION") -> None:
        self.error_code = "LAB_BOUNDARY_VIOLATION"
        if self.error_code not in message:
            message = f"{self.error_code}: {message}"
        super().__init__(message)


def validate_loopback_bind(host: str) -> str:
    """Validate that the target bind host and global safety floors enforce loopback-only lab isolation.

    Raises:
        LabBoundaryError: Always fails closed with `error_code == "LAB_BOUNDARY_VIOLATION"`
            if `not contracts.LOCAL_LAB_ONLY`, `contracts.EXTERNAL_TARGETS_ALLOWED`, or
            `host` is not in `contracts.LOOPBACK_BIND_HOSTS` (`127.0.0.1`, `::1`).
    """
    if not contracts.LOCAL_LAB_ONLY:
        raise LabBoundaryError(
            "LAB_BOUNDARY_VIOLATION: LOCAL_LAB_ONLY safety floor is disabled."
        )
    if contracts.EXTERNAL_TARGETS_ALLOWED:
        raise LabBoundaryError(
            "LAB_BOUNDARY_VIOLATION: EXTERNAL_TARGETS_ALLOWED must remain False."
        )
    if not isinstance(host, str) or host not in contracts.LOOPBACK_BIND_HOSTS:
        raise LabBoundaryError(
            f"LAB_BOUNDARY_VIOLATION: host {host!r} is outside loopback allowlist "
            f"{contracts.LOOPBACK_BIND_HOSTS!r}."
        )
    return host


def _parse_utc_iso(timestamp_utc: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp string (Python 3.9+ compatible)."""
    normalized = timestamp_utc[:-1] + "+00:00" if timestamp_utc.endswith("Z") else timestamp_utc
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_utc_iso(dt: datetime) -> str:
    """Format a timezone-aware UTC datetime as canonical ISO-8601 with trailing Z."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class MetadataRecord:
    """180-day retained communications metadata row (social graph & transport attributes)."""

    record_id: str
    sender: str
    recipient: str
    timestamp_utc: str
    cell_or_ip_tag: str
    payload_bytes: int
    session_id: str
    retention_expires_utc: str


@dataclass
class EscrowedMessage:
    """Provider-held plaintext or escrowed message body stored on the mediation plane."""

    message_id: str
    session_id: str
    sender: str
    recipient: str
    timestamp_utc: str
    plaintext: str
    payload_bytes: int
    tenant_group: str = "default"


@dataclass
class LawfulAccessOrder:
    """Registered lawful-access warrant or production/interception order."""

    order_id: str
    target_user_id: str
    scope: str
    issued_by: str
    issued_at_utc: str
    active: bool = True


@dataclass
class AuditLogEntry:
    """Server-local mutable audit log entry without external client transparency proof."""

    entry_id: int
    timestamp_utc: str
    actor: str
    action: str
    details: dict[str, Any]


@dataclass
class TapCaptureEvent:
    """Intercepted copy queued onto the active lawful-access tap stream."""

    capture_id: str
    order_id: str
    message_id: str
    sender: str
    recipient: str
    timestamp_utc: str
    payload_bytes: int
    authorized: bool
    matched_rule_mode: str


class MockLawfulAccessGateway:
    """Isolated synthetic Electronic Service Provider mediation plane (Part 2 SAAIA model).

    Models a centralized mediation architecture retaining 180 days of metadata, holding
    provider-accessible message plaintext/escrow, routing live intercept orders via a
    mediation queue, and logging events to a mutable server-local audit table.
    """

    def __init__(
        self,
        bind_host: str = "127.0.0.1",
        retention_days: int = contracts.METADATA_RETENTION_DAYS,
        provider_id: str = "mock-esp-ca-01",
        *,
        compartmentalized_per_user_keys: bool = False,
        runtime_drift_guard_enabled: bool = False,
        hardware_kill_switch_enabled: bool = False,
        external_transparency_log_enabled: bool = False,
    ) -> None:
        self.bind_host: str = validate_loopback_bind(bind_host)
        if retention_days < 1:
            raise ValueError("retention_days must be >= 1")
        self.retention_days: int = int(retention_days)
        self.provider_id: str = provider_id

        self.users: dict[str, dict[str, Any]] = {}
        self.metadata_table: list[MetadataRecord] = []
        self.message_store: list[EscrowedMessage] = []
        self.orders: dict[str, LawfulAccessOrder] = {}
        self.audit_log: list[AuditLogEntry] = []
        self.active_tap_queue: list[TapCaptureEvent] = []

        self._routing_rules: dict[str, dict[str, Any]] = {}
        self._compartmentalized_per_user_keys: bool = bool(compartmentalized_per_user_keys)
        self._runtime_drift_guard_enabled: bool = bool(runtime_drift_guard_enabled)
        self._kill_switch_present: bool = bool(hardware_kill_switch_enabled)
        self._external_transparency_log_enabled: bool = bool(external_transparency_log_enabled)
        self._next_audit_id: int = 1
        self._next_capture_seq: int = 1

    def _append_audit(self, actor: str, action: str, details: dict[str, Any], timestamp_utc: str) -> AuditLogEntry:
        entry = AuditLogEntry(
            entry_id=self._next_audit_id,
            timestamp_utc=timestamp_utc,
            actor=actor,
            action=action,
            details=dict(details),
        )
        self._next_audit_id += 1
        self.audit_log.append(entry)
        return entry

    def register_user(self, user_id: str, tenant_group: str = "default") -> None:
        """Register a synthetic subscriber on the mock gateway."""
        if user_id not in self.users:
            self.users[user_id] = {
                "user_id": user_id,
                "tenant_group": tenant_group,
            }
        elif tenant_group != "default":
            self.users[user_id]["tenant_group"] = tenant_group

    def authorize_order(
        self,
        order_id: str,
        target_user_id: str,
        scope: str = "live_intercept_and_metadata",
        issued_by: str = "mock_judicial_authority",
        issued_at_utc: str = "2026-12-16T00:00:00Z",
    ) -> LawfulAccessOrder:
        """Authorize a synthetic lawful-access order and install an exact-match mediation rule."""
        self.register_user(target_user_id)
        order = LawfulAccessOrder(
            order_id=order_id,
            target_user_id=target_user_id,
            scope=scope,
            issued_by=issued_by,
            issued_at_utc=issued_at_utc,
            active=True,
        )
        self.orders[order_id] = order
        self._routing_rules[order_id] = {
            "order_id": order_id,
            "static_policy_target": target_user_id,
            "runtime_match_mode": "exact",
            "runtime_match_value": target_user_id,
            "middleware_version": "router_middleware_v2.3",
        }
        self._append_audit(
            actor=issued_by,
            action="ORDER_AUTHORIZED",
            details={
                "order_id": order_id,
                "target_user_id": target_user_id,
                "scope": scope,
            },
            timestamp_utc=issued_at_utc,
        )
        return order

    def _rule_matches_message(self, rule: dict[str, Any], message: EscrowedMessage) -> bool:
        mode = rule["runtime_match_mode"]
        value = rule["runtime_match_value"]
        if mode == "exact":
            return message.sender == value or message.recipient == value
        if mode == "wildcard_prefix_or_shared_queue":
            prefix = str(value["prefix"])
            shared_tenant = str(value["tenant_group"])
            prefix_hit = message.sender.startswith(prefix) or message.recipient.startswith(prefix)
            tenant_hit = message.tenant_group == shared_tenant
            return prefix_hit or tenant_hit
        return False

    def _run_static_compliance_check(self) -> dict[str, Any]:
        """Evaluate static compliance policy table (checks order-to-rule header binding only).

        Demonstrates why static compliance assertions miss runtime routing/middleware drift:
        every active rule still references a valid order_id and its original static_policy_target.
        """
        checked_rules = 0
        all_valid = True
        for order_id, rule in self._routing_rules.items():
            order = self.orders.get(order_id)
            if order is None or not order.active:
                all_valid = False
                continue
            if rule.get("static_policy_target") != order.target_user_id:
                all_valid = False
            if self._runtime_drift_guard_enabled and (
                rule.get("runtime_match_mode") != "exact"
                or rule.get("runtime_match_value") != order.target_user_id
            ):
                all_valid = False
            checked_rules += 1
        return {
            "compliant": bool(all_valid and checked_rules > 0),
            "checked_rules": checked_rules,
            "check_type": (
                "runtime_match_invariant_guard"
                if self._runtime_drift_guard_enabled
                else "static_order_header_binding"
            ),
        }

    def ingest_message(
        self,
        message_id: str,
        sender: str,
        recipient: str,
        plaintext: str,
        timestamp_utc: str,
        cell_or_ip_tag: str,
        session_id: str,
        tenant_group: str = "default",
    ) -> dict[str, Any]:
        """Ingest a synthetic message into the 180-day metadata store, plaintext store, and active taps."""
        self.register_user(sender, tenant_group=tenant_group)
        self.register_user(recipient, tenant_group=tenant_group)

        payload_bytes = len(plaintext.encode("utf-8"))
        ts = _parse_utc_iso(timestamp_utc)
        expires_utc = _format_utc_iso(ts + timedelta(days=self.retention_days))

        record = MetadataRecord(
            record_id=f"meta-{message_id}",
            sender=sender,
            recipient=recipient,
            timestamp_utc=_format_utc_iso(ts),
            cell_or_ip_tag=cell_or_ip_tag,
            payload_bytes=payload_bytes,
            session_id=session_id,
            retention_expires_utc=expires_utc,
        )
        self.metadata_table.append(record)

        msg = EscrowedMessage(
            message_id=message_id,
            session_id=session_id,
            sender=sender,
            recipient=recipient,
            timestamp_utc=_format_utc_iso(ts),
            plaintext=plaintext,
            payload_bytes=payload_bytes,
            tenant_group=tenant_group,
        )
        self.message_store.append(msg)

        captures_triggered = 0
        for order_id in sorted(self._routing_rules):
            rule = self._routing_rules[order_id]
            order = self.orders.get(order_id)
            if order is None or not order.active:
                continue
            if self._rule_matches_message(rule, msg):
                authorized = (msg.sender == order.target_user_id) or (msg.recipient == order.target_user_id)
                capture = TapCaptureEvent(
                    capture_id=f"tap-{self._next_capture_seq:05d}",
                    order_id=order_id,
                    message_id=msg.message_id,
                    sender=msg.sender,
                    recipient=msg.recipient,
                    timestamp_utc=msg.timestamp_utc,
                    payload_bytes=msg.payload_bytes,
                    authorized=authorized,
                    matched_rule_mode=rule["runtime_match_mode"],
                )
                self._next_capture_seq += 1
                self.active_tap_queue.append(capture)
                captures_triggered += 1
                self._append_audit(
                    actor="mediation_router",
                    action="TAP_CAPTURE_ENQUEUED",
                    details={
                        "capture_id": capture.capture_id,
                        "order_id": order_id,
                        "message_id": msg.message_id,
                    },
                    timestamp_utc=msg.timestamp_utc,
                )

        return {
            "message_id": message_id,
            "metadata_record_id": record.record_id,
            "payload_bytes": payload_bytes,
            "captures_triggered": captures_triggered,
        }

    def _all_known_users(self) -> set[str]:
        users = set(self.users.keys())
        for rec in self.metadata_table:
            users.add(rec.sender)
            users.add(rec.recipient)
        for msg in self.message_store:
            users.add(msg.sender)
            users.add(msg.recipient)
        return users

    def simulate_centralized_blast_radius(
        self,
        compromised_actor: str = "simulated_apt_mediation_cred",
    ) -> dict[str, Any]:
        """Failure Mode A: Compromise of one privileged mediation credential.

        Demonstrates that compromising a single privileged credential on a centralized
        mediation plane exposes 100% of active lawful-access intercepts (including target
        identities), the entire 180-day metadata retention store, and all provider-held
        plaintext/escrowed messages across every subscriber.
        """
        all_users = self._all_known_users()
        total_users = len(all_users)
        total_records = len(self.metadata_table)
        total_messages = len(self.message_store)
        total_plaintext_bytes = sum(m.payload_bytes for m in self.message_store)

        authorized_target_users = sorted({o.target_user_id for o in self.orders.values() if o.active})
        authorized_set = set(authorized_target_users)

        # Under an uncompartmentalized centralized mediation plane, one privileged credential
        # reaches every subscriber record; under per-user key compartmentalization, exposure is
        # bounded to the compromised target scope only.
        if self._compartmentalized_per_user_keys and authorized_set:
            exposed_metadata_list = [
                rec
                for rec in self.metadata_table
                if rec.sender in authorized_set or rec.recipient in authorized_set
            ]
            exposed_messages_list = [
                msg
                for msg in self.message_store
                if msg.sender in authorized_set or msg.recipient in authorized_set
            ]
            exposed_user_set: set[str] = set(authorized_set)
            exposed_active_intercepts = sum(
                1 for tap in self.active_tap_queue if tap.authorized
            )
            exposed_order_ids = sorted(
                oid for oid, order in self.orders.items() if order.target_user_id in authorized_set
            )
        else:
            exposed_metadata_list = list(self.metadata_table)
            exposed_messages_list = list(self.message_store)
            exposed_user_set = set(self.users.keys())
            for rec in exposed_metadata_list:
                exposed_user_set.add(rec.sender)
                exposed_user_set.add(rec.recipient)
            for msg in exposed_messages_list:
                exposed_user_set.add(msg.sender)
                exposed_user_set.add(msg.recipient)
            exposed_active_intercepts = len(self.active_tap_queue)
            exposed_order_ids = sorted(self.orders.keys())

        exposed_users = len(exposed_user_set)
        exposed_metadata_records = len(exposed_metadata_list)
        exposed_plaintext_messages = len(exposed_messages_list)
        exposed_plaintext_bytes = sum(m.payload_bytes for m in exposed_messages_list)

        blast_radius_ratio = (exposed_users / total_users) if total_users > 0 else 0.0
        metadata_exposure_ratio = (exposed_metadata_records / total_records) if total_records > 0 else 0.0
        plaintext_exposure_ratio = (
            exposed_plaintext_bytes / total_plaintext_bytes if total_plaintext_bytes > 0 else 0.0
        )

        # Compute deterministic digest of compromised exfiltration dump (no raw plaintext leaked in receipt)
        exfil_hasher = hashlib.sha256()
        for msg in exposed_messages_list:
            exfil_hasher.update(msg.message_id.encode("utf-8"))
            exfil_hasher.update(b":")
            exfil_hasher.update(msg.plaintext.encode("utf-8"))
            exfil_hasher.update(b"\n")

        demonstrated = bool(
            total_users > 0
            and blast_radius_ratio == 1.0
            and exposed_users == total_users
            and exposed_metadata_records == total_records
            and exposed_plaintext_bytes > 0
        )

        return {
            "failure_mode": "centralized_blast_radius",
            "compromised_actor": compromised_actor,
            "compartmentalized_per_user_keys": self._compartmentalized_per_user_keys,
            "retention_window_days": self.retention_days,
            "total_users": total_users,
            "authorized_target_users_count": len(authorized_target_users),
            "exposed_users": exposed_users,
            "total_records": total_records,
            "exposed_metadata_records": exposed_metadata_records,
            "total_messages": total_messages,
            "exposed_plaintext_messages": exposed_plaintext_messages,
            "exposed_plaintext_bytes": exposed_plaintext_bytes,
            "exposed_active_intercepts": exposed_active_intercepts,
            "exposed_order_ids": exposed_order_ids,
            "blast_radius_ratio": round(blast_radius_ratio, 6),
            "metadata_exposure_ratio": round(metadata_exposure_ratio, 6),
            "plaintext_exposure_ratio": round(plaintext_exposure_ratio, 6),
            "exfiltrated_dump_sha256": exfil_hasher.hexdigest(),
            "demonstrated": demonstrated,
        }

    def simulate_software_config_drift(
        self,
        routine_update_tag: str = "router_middleware_v2.4",
    ) -> dict[str, Any]:
        """Failure Mode B: Routine software/config update silently widens intercept scope.

        Models a routine middleware routing refactor (shared tenant queue / wildcard prefix
        key normalization) bolted onto a static compliance rule table. Runtime intercept
        capture silently expands to unauthorized subscribers while the static compliance
        check continues reporting `compliant == True`.
        """
        created_fallback_order = False
        fallback_order_id = "ORD-DRIFT-FALLBACK-001"
        if not self.orders:
            known = sorted(self._all_known_users())
            if known:
                self.authorize_order(
                    order_id=fallback_order_id,
                    target_user_id=known[0],
                    scope="live_intercept_and_metadata",
                    issued_by="mock_judicial_authority",
                )
                created_fallback_order = True

        # Snapshot exact routing rules so the experiment is non-destructive and repeatable
        saved_rules = {oid: dict(rule) for oid, rule in self._routing_rules.items()}
        try:
            authorized_targets = {o.target_user_id for o in self.orders.values() if o.active}

            # Apply routine middleware update: wildcard prefix + shared tenant queue fan-out
            for order_id, rule in self._routing_rules.items():
                target = str(rule["static_policy_target"])
                target_prefix = (target.split("_")[0] + "_") if "_" in target else target[:3]
                target_tenant = self.users.get(target, {}).get("tenant_group", "default")
                rule["runtime_match_mode"] = "wildcard_prefix_or_shared_queue"
                rule["runtime_match_value"] = {
                    "prefix": target_prefix,
                    "tenant_group": target_tenant,
                }
                rule["middleware_version"] = routine_update_tag

            # Static compliance check still validates only order-to-rule header metadata
            compliance_check = self._run_static_compliance_check()

            # Replay the synthetic message stream through the drifted mediation router
            authorized_captures = 0
            unauthorized_captures = 0
            unauthorized_users: set[str] = set()
            unauthorized_bytes = 0

            for msg in self.message_store:
                matched_any = False
                for order_id in sorted(self._routing_rules):
                    order = self.orders.get(order_id)
                    if order is None or not order.active:
                        continue
                    if self._rule_matches_message(self._routing_rules[order_id], msg):
                        matched_any = True
                        break
                if not matched_any:
                    continue

                is_authorized = (msg.sender in authorized_targets) or (msg.recipient in authorized_targets)
                if is_authorized:
                    authorized_captures += 1
                else:
                    unauthorized_captures += 1
                    unauthorized_bytes += msg.payload_bytes
                    unauthorized_users.add(msg.sender)
                    unauthorized_users.add(msg.recipient)

            static_compliant = bool(compliance_check["compliant"])
            drift_undetected = bool(static_compliant and unauthorized_captures > 0)
            demonstrated = bool(drift_undetected and unauthorized_captures > 0 and static_compliant)

            return {
                "failure_mode": "software_config_drift",
                "routine_update_tag": routine_update_tag,
                "drift_mechanism": "wildcard_tenant_prefix_and_shared_queue_fanout",
                "authorized_target_users": sorted(authorized_targets),
                "authorized_captures": authorized_captures,
                "unauthorized_captures": unauthorized_captures,
                "unauthorized_users_count": len(unauthorized_users),
                "unauthorized_plaintext_bytes": unauthorized_bytes,
                "compliant": static_compliant,
                "static_compliance_reports_compliant": static_compliant,
                "static_compliance_check": compliance_check,
                "drift_undetected": drift_undetected,
                "demonstrated": demonstrated,
            }
        finally:
            self._routing_rules = saved_rules
            if created_fallback_order:
                self.orders.pop(fallback_order_id, None)
                self._routing_rules.pop(fallback_order_id, None)

    def simulate_no_off_switch_persistence(
        self,
        breach_detected_at_step: int = 3,
        takedown_delay_steps: int = 5,
    ) -> dict[str, Any]:
        """Failure Mode C: Residual exfiltration when mandated access lacks a local kill-switch.

        Demonstrates that after a breach is detected at `breach_detected_at_step`, an operator
        without an independent cryptographic kill-switch or unilateral revocation breaker suffers
        continued residual exfiltration across `takedown_delay_steps` while awaiting external
        revocation approval.
        """
        if breach_detected_at_step < 1:
            raise ValueError("breach_detected_at_step must be >= 1")
        if takedown_delay_steps < 1:
            raise ValueError("takedown_delay_steps must be >= 1")

        total_steps = breach_detected_at_step + takedown_delay_steps
        store_len = len(self.message_store)
        batch_size = max(1, store_len // total_steps) if store_len > 0 else 0
        kill_switch_present = self._kill_switch_present

        timeline: list[dict[str, Any]] = []
        pre_detection_exfil_events = 0
        pre_detection_exfil_bytes = 0
        residual_exfil_events = 0
        residual_exfil_bytes = 0

        cursor = 0
        for step in range(1, total_steps + 1):
            hook_active = True
            if step > breach_detected_at_step and kill_switch_present:
                hook_active = False

            if hook_active and store_len > 0 and batch_size > 0:
                step_msgs = [
                    self.message_store[(cursor + offset) % store_len]
                    for offset in range(batch_size)
                ]
                cursor = (cursor + batch_size) % store_len
                step_events = len(step_msgs)
                step_bytes = sum(m.payload_bytes for m in step_msgs)
            else:
                step_events = 0
                step_bytes = 0

            if step < breach_detected_at_step:
                phase = "covert_exfiltration_pre_detection"
                pre_detection_exfil_events += step_events
                pre_detection_exfil_bytes += step_bytes
            elif step == breach_detected_at_step:
                phase = (
                    "breach_detected_hardware_kill_switch_engaged"
                    if kill_switch_present
                    else "breach_detected_local_shutoff_blocked_no_kill_switch"
                )
                pre_detection_exfil_events += step_events
                pre_detection_exfil_bytes += step_bytes
            elif kill_switch_present:
                phase = "contained_by_hardware_kill_switch"
            else:
                phase = "residual_exfiltration_pending_external_takedown"
                residual_exfil_events += step_events
                residual_exfil_bytes += step_bytes

            timeline.append(
                {
                    "step": step,
                    "phase": phase,
                    "events_exfiltrated": step_events,
                    "bytes_exfiltrated": step_bytes,
                    "mediation_hook_active": hook_active,
                }
            )

        local_emergency_shutoff_succeeded = bool(kill_switch_present)
        demonstrated = bool((not kill_switch_present) and residual_exfil_events > 0)

        return {
            "failure_mode": "no_off_switch_persistence",
            "breach_detected_at_step": breach_detected_at_step,
            "takedown_delay_steps": takedown_delay_steps,
            "kill_switch_present": kill_switch_present,
            "local_emergency_shutoff_succeeded": local_emergency_shutoff_succeeded,
            "pre_detection_exfil_events": pre_detection_exfil_events,
            "pre_detection_exfil_bytes": pre_detection_exfil_bytes,
            "residual_exfil_steps": 0 if kill_switch_present else takedown_delay_steps,
            "residual_exfil_events": residual_exfil_events,
            "residual_exfil_bytes": residual_exfil_bytes,
            "timeline": timeline,
            "demonstrated": demonstrated,
        }

    def simulate_audit_visibility_gap(self) -> dict[str, Any]:
        """Failure Mode D: Privileged read bypassing or truncating mutable server-local audit logs.

        Demonstrates that without an externally verified append-only transparency log, a
        privileged actor with direct mediation-plane access can read retained metadata and
        plaintext messages without appending an audit entry—or truncate the local log—leaving
        zero verifiable transparency proof for affected subscribers.
        """
        audit_entries_before = len(self.audit_log)
        external_transparency_verified = bool(self._external_transparency_log_enabled)

        # 1. Direct backing-store read; externally attested transparency log records every read
        silently_read_metadata = list(self.metadata_table)
        silently_read_messages = list(self.message_store)

        if external_transparency_verified:
            self._append_audit(
                actor="external_transparency_witness",
                action="ATTESTED_STORE_READ",
                details={"records": len(silently_read_metadata)},
                timestamp_utc="2026-12-16T12:05:00Z",
            )
            audit_entries_after_silent_read = len(self.audit_log)
            local_log_truncation_succeeded = False
            silent_read_possible = False
            client_notified = True
            records_read_silently = 0
            plaintext_messages_read_silently = 0
            plaintext_bytes_read = 0
        else:
            audit_entries_after_silent_read = len(self.audit_log)
            # 2. Demonstrate server-local mutable audit log truncation on a faithful working copy
            mutable_log_copy = list(self.audit_log)
            synthetic_probe_entry = AuditLogEntry(
                entry_id=self._next_audit_id,
                timestamp_utc="2026-12-16T12:05:00Z",
                actor="privileged_db_admin",
                action="BULK_STORE_EXPORT",
                details={"records": len(silently_read_metadata)},
            )
            mutable_log_copy.append(synthetic_probe_entry)
            length_with_logged_export = len(mutable_log_copy)
            # Privileged operator truncates trailing entry from server-local log
            mutable_log_copy.pop()
            length_after_truncation = len(mutable_log_copy)
            local_log_truncation_succeeded = bool(
                length_with_logged_export == audit_entries_before + 1
                and length_after_truncation == audit_entries_before
            )
            silent_read_possible = bool(
                audit_entries_before == audit_entries_after_silent_read
                and (len(silently_read_metadata) > 0 or len(silently_read_messages) > 0)
            )
            client_notified = False
            records_read_silently = len(silently_read_metadata)
            plaintext_messages_read_silently = len(silently_read_messages)
            plaintext_bytes_read = sum(m.payload_bytes for m in silently_read_messages)

        demonstrated = bool(
            silent_read_possible
            and local_log_truncation_succeeded
            and (not external_transparency_verified)
        )

        return {
            "failure_mode": "audit_visibility_gap",
            "audit_entries_before": audit_entries_before,
            "audit_entries_after_silent_read": audit_entries_after_silent_read,
            "records_read_silently": records_read_silently,
            "plaintext_messages_read_silently": plaintext_messages_read_silently,
            "plaintext_bytes_read_silently": plaintext_bytes_read,
            "local_log_truncation_succeeded": local_log_truncation_succeeded,
            "silent_read_possible": silent_read_possible,
            "external_transparency_verified": external_transparency_verified,
            "client_notified": client_notified,
            "demonstrated": demonstrated,
        }

    def run_loopback_http_selftest(self, host: str | None = None) -> dict[str, Any]:
        """Optional loopback-bound `http.server` self-test strictly on `127.0.0.1` or `::1`.

        Binds an ephemeral port on loopback only, issues one synthetic `GET /health`
        check over loopback, and tears down the server cleanly in `finally:`.
        """
        target_host = validate_loopback_bind(self.bind_host if host is None else host)
        gateway_ref = self

        class _LoopbackHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path != "/health":
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(
                    {
                        "status": "ok",
                        "local_lab_only": contracts.LOCAL_LAB_ONLY,
                        "provider_id": gateway_ref.provider_id,
                        "bind_host": target_host,
                        "metadata_records": len(gateway_ref.metadata_table),
                        "message_count": len(gateway_ref.message_store),
                        "active_orders": len(gateway_ref.orders),
                    },
                    sort_keys=True,
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        addr_family = socket.AF_INET6 if ":" in target_host else socket.AF_INET

        class _LoopbackHTTPServer(http.server.HTTPServer):
            address_family = addr_family
            allow_reuse_address = True

        server = _LoopbackHTTPServer((target_host, 0), _LoopbackHandler)
        bound_port = int(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection(target_host, bound_port, timeout=2.0)
            try:
                conn.request("GET", "/health")
                resp = conn.getresponse()
                status_code = resp.status
                payload = json.loads(resp.read().decode("utf-8"))
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

        return {
            "bind_host": target_host,
            "ephemeral_port": bound_port,
            "http_status": status_code,
            "response": payload,
            "loopback_verified": bool(status_code == 200 and payload.get("local_lab_only") is True),
        }


__all__ = [
    "AuditLogEntry",
    "EscrowedMessage",
    "LabBoundaryError",
    "LawfulAccessOrder",
    "MetadataRecord",
    "MockLawfulAccessGateway",
    "TapCaptureEvent",
    "validate_loopback_bind",
]
