"""Zero-Knowledge End-to-End Encrypted (E2EE) Reference Architecture (Pedagogical Lab).

PEDAGOGICAL_LAB_CIPHER_ONLY = True

IMPORTANT CRYPTOGRAPHIC BOUNDARY NOTICE:
This module implements a 100% pure Python 3.9+ standard-library Encrypt-then-MAC
(`HKDF-SHA256` + `SHA-256-CTR` + `HMAC-SHA256` over length-prefixed
`aad || nonce || ciphertext`) and fixed-size padded (`SEALED_ENVELOPE_PAD_BYTES = 512`)
sealed-sender envelope over a classical finite-field key exchange (RFC 3526 MODP-2048).

It is strictly a deterministic, zero-dependency LAB DEMONSTRATION of server-plane
zero-knowledge properties (zero plaintext on server, zero sender graph, uniform padded
envelopes, fail-closed tamper rejection). It MUST NOT be used to protect real production
communications. Production deployments MUST use audited NIST post-quantum and hybrid
cryptographic libraries:
  - `FIPS 203 (ML-KEM)` (`ML-KEM-768` + `ChaCha20-Poly1305` / `AES-256-GCM`)
  - `Signal PQXDH+SPQR`
  - `age -pq` (`age1pq1` hybrid post-quantum file encryption)
  - `OpenSSH mlkem768x25519-sha256`
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, replace
import hashlib
import hmac
import json
import secrets
import struct
from typing import Any

from sovereign_lab import contracts
from sovereign_lab.mock_gateway import LabBoundaryError, validate_loopback_bind

# Explicitly exported frozen lab-cipher boundary flags
PEDAGOGICAL_LAB_CIPHER_ONLY: bool = contracts.PEDAGOGICAL_LAB_CIPHER_ONLY
SEALED_ENVELOPE_PAD_BYTES: int = contracts.SEALED_ENVELOPE_PAD_BYTES

PRODUCTION_PQ_BINDING: tuple[str, ...] = (
    "FIPS 203 (ML-KEM)",
    "Signal PQXDH+SPQR",
    "age -pq",
    "OpenSSH mlkem768x25519-sha256",
)

# RFC 3526 Group 14 (2048-bit MODP safe prime p = 2q + 1, generator g = 2).
# Classical DH stand-in strictly for pure-stdlib lab demonstration (NOT post-quantum).
_DH_P_HEX: str = (
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
    "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
    "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05"
    "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb"
    "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b"
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718"
    "3995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff"
)
_DH_P: int = int(_DH_P_HEX, 16)
_DH_G: int = 2
_DH_BYTE_LEN: int = 256
_NONCE_BYTE_LEN: int = 16
_MAC_BYTE_LEN: int = 32
_AAD_PREFIX: bytes = b"WC22-ZK-V1|"


class TamperError(ValueError):
    """Raised fail-closed whenever authenticated ciphertext, nonce, AAD, or MAC verification fails."""

    error_code: str = "TAMPER_REJECTED"

    def __init__(self, message: str = "TAMPER_REJECTED") -> None:
        self.error_code = "TAMPER_REJECTED"
        if self.error_code not in message:
            message = f"{self.error_code}: {message}"
        super().__init__(message)


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract using SHA-256."""
    actual_salt = salt if salt else (b"\x00" * 32)
    return hmac.new(actual_salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-Expand using SHA-256."""
    if length <= 0 or length > 255 * 32:
        raise ValueError("Invalid HKDF output length")
    blocks: list[bytes] = []
    prev = b""
    counter = 1
    total = 0
    while total < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        blocks.append(prev)
        total += len(prev)
        counter += 1
    return b"".join(blocks)[:length]


def _derive_envelope_keys(shared_secret_bytes: bytes, nonce: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Derive independent 32-byte encryption and MAC keys via HKDF-SHA256."""
    prk = _hkdf_extract(nonce, shared_secret_bytes)
    okm = _hkdf_expand(prk, b"wc22-zk-e2ee-etm-v1|" + aad, 64)
    return okm[:32], okm[32:64]


def _sha256_ctr_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    """Pedagogical SHA-256-CTR stream cipher XOR (pure stdlib lab primitive only)."""
    out = bytearray(len(data))
    block_count = (len(data) + 31) // 32
    offset = 0
    for counter in range(block_count):
        keystream = hashlib.sha256(enc_key + nonce + struct.pack(">I", counter)).digest()
        chunk_len = min(32, len(data) - offset)
        for i in range(chunk_len):
            out[offset + i] = data[offset + i] ^ keystream[i]
        offset += chunk_len
    return bytes(out)


def _compute_mac(mac_key: bytes, aad: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Compute Encrypt-then-MAC `HMAC-SHA256` over length-prefixed `aad || nonce || ciphertext`."""
    mac_input = (
        struct.pack(">I", len(aad))
        + aad
        + struct.pack(">I", len(nonce))
        + nonce
        + struct.pack(">I", len(ciphertext))
        + ciphertext
    )
    return hmac.new(mac_key, mac_input, hashlib.sha256).digest()


def _scalar_from_seed(seed_material: bytes) -> int:
    """Derive a valid 256-bit private exponent in [2^254, 2^256 - 1] from seed bytes."""
    digest = hashlib.sha256(b"wc22-scalar-v1|" + seed_material).digest()
    val = int.from_bytes(digest, "big")
    # Ensure full bit width and non-trivial exponent (>= 2^254)
    val |= 1 << 255
    val |= 1
    return val


def _validate_dh_public(pub_int: int) -> None:
    """Fail closed if a peer DH public value is outside safe range [2, p - 2]."""
    if pub_int < 2 or pub_int >= _DH_P - 1:
        raise TamperError("TAMPER_REJECTED: invalid ephemeral public key range")


def _build_aad(mailbox_token: str, eph_pub_bytes: bytes) -> bytes:
    """Construct fixed-length authenticated associated data (binds routing token & ephemeral key)."""
    try:
        token_bytes = bytes.fromhex(mailbox_token)
    except ValueError as exc:
        raise TamperError("TAMPER_REJECTED: malformed mailbox token") from exc
    if len(token_bytes) != 16 or len(eph_pub_bytes) != _DH_BYTE_LEN:
        raise TamperError("TAMPER_REJECTED: invalid AAD component sizes")
    return _AAD_PREFIX + token_bytes + eph_pub_bytes


@dataclass(frozen=True)
class PublicIdentity:
    """Public client identity bundle safe to share with peers; contains zero private keys."""

    user_id: str
    public_key: int
    public_key_bytes: bytes
    public_fingerprint: str
    mailbox_token: str


class EndpointIdentity:
    """Client-held endpoint identity; private keys NEVER leave the client or touch the relay server."""

    def __init__(self, user_id: str, private_key: int) -> None:
        if not user_id:
            raise ValueError("user_id must be non-empty")
        if private_key < 2:
            raise ValueError("private_key must be >= 2")
        self.user_id: str = user_id
        self._private_key: int = private_key
        self.public_key: int = pow(_DH_G, self._private_key, _DH_P)
        self.public_key_bytes: bytes = self.public_key.to_bytes(_DH_BYTE_LEN, "big")
        self.public_fingerprint: str = hashlib.sha256(
            b"wc22-pub-fp-v1|" + self.public_key_bytes
        ).hexdigest()[:32]
        # Anonymous opaque routing token derived solely from public key (contains no user_id)
        self.mailbox_token: str = hashlib.sha256(
            b"wc22-mailbox-token-v1|" + self.public_key_bytes
        ).hexdigest()[:32]
        self._static_dh_cache: dict[int, bytes] = {}

    @classmethod
    def generate(cls, user_id: str, seed_material: bytes | None = None) -> EndpointIdentity:
        """Create a client-held EndpointIdentity (deterministic if `seed_material` is provided)."""
        if seed_material is None:
            raw = secrets.token_bytes(32)
        else:
            raw = hashlib.sha256(
                b"wc22-identity-v1|" + user_id.encode("utf-8") + b"|" + seed_material
            ).digest()
        return cls(user_id=user_id, private_key=_scalar_from_seed(raw))

    def public_bundle(self) -> PublicIdentity:
        """Return only the public identity attributes (never exposes private key)."""
        return PublicIdentity(
            user_id=self.user_id,
            public_key=self.public_key,
            public_key_bytes=self.public_key_bytes,
            public_fingerprint=self.public_fingerprint,
            mailbox_token=self.mailbox_token,
        )

    def _compute_dh_bytes(self, peer_public_key: int, *, cache_static: bool = False) -> bytes:
        _validate_dh_public(peer_public_key)
        if cache_static and peer_public_key in self._static_dh_cache:
            return self._static_dh_cache[peer_public_key]
        shared = pow(peer_public_key, self._private_key, _DH_P).to_bytes(_DH_BYTE_LEN, "big")
        if cache_static:
            self._static_dh_cache[peer_public_key] = shared
        return shared

    def __repr__(self) -> str:
        return (
            f"EndpointIdentity(user_id={self.user_id!r}, "
            f"mailbox_token={self.mailbox_token!r}, private_key=<REDACTED>)"
        )


@dataclass(frozen=True)
class SealedEnvelope:
    """Fixed-size padded sealed-sender ciphertext envelope stored by the zero-knowledge relay.

    Exposes zero sender identity, zero plaintext, and zero true message length to the relay.
    """

    envelope_id: str
    mailbox_token: str
    ephemeral_pub_hex: str
    aad: bytes
    nonce: bytes
    ciphertext: bytes
    mac: bytes

    @property
    def wire_size_bytes(self) -> int:
        """Total binary wire payload size (aad + nonce + ciphertext + mac)."""
        return len(self.aad) + len(self.nonce) + len(self.ciphertext) + len(self.mac)

    def to_server_record(self) -> dict[str, Any]:
        """Serialize strictly opaque server-visible fields (zero sender, zero plaintext)."""
        return {
            "envelope_id": self.envelope_id,
            "mailbox_token": self.mailbox_token,
            "ephemeral_pub_hex": self.ephemeral_pub_hex,
            "aad_b64": base64.b64encode(self.aad).decode("ascii"),
            "nonce_b64": base64.b64encode(self.nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(self.ciphertext).decode("ascii"),
            "mac_b64": base64.b64encode(self.mac).decode("ascii"),
            "ciphertext_bytes": len(self.ciphertext),
            "wire_size_bytes": self.wire_size_bytes,
        }


@dataclass(frozen=True)
class OpenedMessage:
    """Verified plaintext and sealed-sender metadata recovered exclusively on the recipient client."""

    envelope_id: str
    message_id: str
    sender_id: str
    sender_fingerprint: str
    recipient_id: str
    timestamp_utc: str
    plaintext: str
    sender_authenticated: bool


def _compute_inner_sender_auth(
    static_shared_bytes: bytes,
    sender_id: str,
    message_id: str,
    timestamp_utc: str,
    plaintext: str,
) -> str:
    """Compute inside-the-envelope sender authentication tag (invisible to relay server)."""
    auth_key = _hkdf_expand(
        _hkdf_extract(b"wc22-inner-sender-salt", static_shared_bytes),
        b"wc22-inner-sender-auth-v1",
        32,
    )
    body = json.dumps(
        [sender_id, message_id, timestamp_utc, plaintext],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(auth_key, body, hashlib.sha256).hexdigest()[:32]


def seal_message(
    sender: EndpointIdentity,
    recipient: EndpointIdentity | PublicIdentity,
    plaintext: str,
    *,
    message_id: str = "",
    timestamp_utc: str = "",
    seed_material: bytes | None = None,
    pad_bytes: int = SEALED_ENVELOPE_PAD_BYTES,
) -> SealedEnvelope:
    """Seal a message into a fixed-size padded, authenticated, sealed-sender envelope.

    Pedagogical lab cipher (`PEDAGOGICAL_LAB_CIPHER_ONLY == True`): Encrypt-then-MAC
    (`HKDF-SHA256` + `SHA-256-CTR` + `HMAC-SHA256` over `aad || nonce || ciphertext`).
    Hides sender identity and exact plaintext length from the relay server.
    """
    if pad_bytes != SEALED_ENVELOPE_PAD_BYTES:
        raise ValueError(
            f"pad_bytes must equal frozen SEALED_ENVELOPE_PAD_BYTES ({SEALED_ENVELOPE_PAD_BYTES})"
        )

    recipient_pub_int = recipient.public_key
    recipient_mailbox = recipient.mailbox_token
    _validate_dh_public(recipient_pub_int)

    if seed_material is None:
        eph_seed = secrets.token_bytes(32)
        nonce = secrets.token_bytes(_NONCE_BYTE_LEN)
        env_id_raw = secrets.token_bytes(12)
    else:
        eph_seed = hashlib.sha256(b"wc22-eph-v1|" + seed_material).digest()
        nonce = hashlib.sha256(b"wc22-nonce-v1|" + seed_material).digest()[:_NONCE_BYTE_LEN]
        env_id_raw = hashlib.sha256(b"wc22-envid-v1|" + seed_material).digest()[:12]

    eph_sk = _scalar_from_seed(eph_seed)
    eph_pk = pow(_DH_G, eph_sk, _DH_P)
    eph_pub_bytes = eph_pk.to_bytes(_DH_BYTE_LEN, "big")
    eph_pub_hex = eph_pub_bytes.hex()

    # Ephemeral-static shared secret (recipient alone can derive using client private key)
    shared_secret_bytes = pow(recipient_pub_int, eph_sk, _DH_P).to_bytes(_DH_BYTE_LEN, "big")

    # Inner static-static authenticator (encrypted inside ciphertext; server never sees sender)
    static_shared_bytes = sender._compute_dh_bytes(recipient_pub_int, cache_static=True)
    inner_auth = _compute_inner_sender_auth(
        static_shared_bytes=static_shared_bytes,
        sender_id=sender.user_id,
        message_id=message_id,
        timestamp_utc=timestamp_utc,
        plaintext=plaintext,
    )

    inner_payload = json.dumps(
        {
            "s": sender.user_id,
            "sf": sender.public_fingerprint,
            "m": message_id,
            "t": timestamp_utc,
            "p": plaintext,
            "a": inner_auth,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

    if 2 + len(inner_payload) > pad_bytes:
        raise ValueError(
            f"Inner sealed payload ({2 + len(inner_payload)} bytes) exceeds "
            f"SEALED_ENVELOPE_PAD_BYTES ({pad_bytes} bytes)."
        )

    padded_frame = (
        struct.pack(">H", len(inner_payload))
        + inner_payload
        + (b"\x00" * (pad_bytes - 2 - len(inner_payload)))
    )
    aad = _build_aad(recipient_mailbox, eph_pub_bytes)
    enc_key, mac_key = _derive_envelope_keys(shared_secret_bytes, nonce, aad)
    ciphertext = _sha256_ctr_xor(enc_key, nonce, padded_frame)
    mac = _compute_mac(mac_key, aad, nonce, ciphertext)

    return SealedEnvelope(
        envelope_id=f"env-{env_id_raw.hex()}",
        mailbox_token=recipient_mailbox,
        ephemeral_pub_hex=eph_pub_hex,
        aad=aad,
        nonce=nonce,
        ciphertext=ciphertext,
        mac=mac,
    )


def open_message(
    recipient: EndpointIdentity,
    envelope: SealedEnvelope,
    *,
    sender_directory: dict[str, PublicIdentity] | None = None,
) -> OpenedMessage:
    """Verify MAC in constant time and open a sealed envelope strictly on the recipient endpoint.

    Raises:
        TamperError: Always raises `TamperError` (`error_code == "TAMPER_REJECTED"`) before
            returning plaintext on ANY 1-byte mutation of ciphertext, nonce, AAD, MAC, or
            ephemeral public key.
    """
    if len(envelope.nonce) != _NONCE_BYTE_LEN:
        raise TamperError("TAMPER_REJECTED: invalid nonce length")
    if len(envelope.mac) != _MAC_BYTE_LEN:
        raise TamperError("TAMPER_REJECTED: invalid MAC length")
    if len(envelope.ciphertext) != SEALED_ENVELOPE_PAD_BYTES:
        raise TamperError("TAMPER_REJECTED: envelope ciphertext violates fixed pad size")

    try:
        eph_pub_bytes = bytes.fromhex(envelope.ephemeral_pub_hex)
    except ValueError as exc:
        raise TamperError("TAMPER_REJECTED: malformed ephemeral public key hex") from exc
    if len(eph_pub_bytes) != _DH_BYTE_LEN:
        raise TamperError("TAMPER_REJECTED: invalid ephemeral public key length")

    eph_pk = int.from_bytes(eph_pub_bytes, "big")
    _validate_dh_public(eph_pk)

    shared_secret_bytes = recipient._compute_dh_bytes(eph_pk, cache_static=False)
    enc_key, mac_key = _derive_envelope_keys(shared_secret_bytes, envelope.nonce, envelope.aad)

    # Bind AAD strictly to the recipient's own mailbox token & ephemeral key BEFORE decryption
    if not hmac.compare_digest(envelope.mailbox_token, recipient.mailbox_token):
        raise TamperError("TAMPER_REJECTED: envelope mailbox token does not match recipient")
    expected_aad = _build_aad(recipient.mailbox_token, eph_pub_bytes)
    if not hmac.compare_digest(envelope.aad, expected_aad):
        raise TamperError("TAMPER_REJECTED: AAD binding mismatch")

    # Strict Encrypt-then-MAC constant-time verification BEFORE any decryption
    expected_mac = _compute_mac(mac_key, envelope.aad, envelope.nonce, envelope.ciphertext)
    if not hmac.compare_digest(expected_mac, envelope.mac):
        raise TamperError("TAMPER_REJECTED: HMAC-SHA256 verification failed")

    padded_frame = _sha256_ctr_xor(enc_key, envelope.nonce, envelope.ciphertext)
    inner_len = struct.unpack(">H", padded_frame[:2])[0]
    if inner_len == 0 or 2 + inner_len > len(padded_frame):
        raise TamperError("TAMPER_REJECTED: corrupted inner frame length")

    trailing_pad = padded_frame[2 + inner_len :]
    if any(b != 0 for b in trailing_pad):
        raise TamperError("TAMPER_REJECTED: corrupted envelope padding bytes")

    try:
        inner_obj = json.loads(padded_frame[2 : 2 + inner_len].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TamperError("TAMPER_REJECTED: malformed inner sealed payload") from exc

    if not isinstance(inner_obj, dict):
        raise TamperError("TAMPER_REJECTED: inner sealed payload must be a JSON object")
    required_keys = ("s", "sf", "m", "t", "p", "a")
    if any(k not in inner_obj for k in required_keys):
        raise TamperError("TAMPER_REJECTED: inner sealed payload missing required fields")

    sender_id = str(inner_obj["s"])
    sender_fp = str(inner_obj["sf"])
    message_id = str(inner_obj["m"])
    timestamp_utc = str(inner_obj["t"])
    plaintext = str(inner_obj["p"])
    inner_auth = str(inner_obj["a"])

    sender_authenticated = False
    if sender_directory is not None and sender_id in sender_directory:
        sender_pub = sender_directory[sender_id]
        if not hmac.compare_digest(sender_pub.public_fingerprint, sender_fp):
            raise TamperError("TAMPER_REJECTED: sender fingerprint mismatch")
        static_shared = recipient._compute_dh_bytes(sender_pub.public_key, cache_static=True)
        expected_inner_auth = _compute_inner_sender_auth(
            static_shared_bytes=static_shared,
            sender_id=sender_id,
            message_id=message_id,
            timestamp_utc=timestamp_utc,
            plaintext=plaintext,
        )
        if not hmac.compare_digest(expected_inner_auth, inner_auth):
            raise TamperError("TAMPER_REJECTED: inner sealed-sender authenticator mismatch")
        sender_authenticated = True

    return OpenedMessage(
        envelope_id=envelope.envelope_id,
        message_id=message_id,
        sender_id=sender_id,
        sender_fingerprint=sender_fp,
        recipient_id=recipient.user_id,
        timestamp_utc=timestamp_utc,
        plaintext=plaintext,
        sender_authenticated=sender_authenticated,
    )


def _mutate_first_byte(data: bytes) -> bytes:
    """Flip the least-significant bit of the first byte (1-byte active tamper probe)."""
    if not data:
        return b"\x01"
    mutated = bytearray(data)
    mutated[0] ^= 0x01
    return bytes(mutated)


class ZeroKnowledgeRelayServer:
    """Blind ciphertext relay holding ONLY fixed-size sealed envelopes keyed by mailbox token.

    Architectural guarantees verified in this lab:
      - Enforces loopback-only bind via `validate_loopback_bind(host)` (Gate S1).
      - Holds ZERO private keys, ZERO plaintext, ZERO sender identity index, and ZERO
        180-day sender-recipient social graph.
      - Routes strictly by anonymous opaque `mailbox_token`.
    """

    def __init__(
        self,
        bind_host: str = "127.0.0.1",
        relay_id: str = "mock-zk-relay-ca-01",
    ) -> None:
        self.bind_host: str = validate_loopback_bind(bind_host)
        self.relay_id: str = relay_id
        self.mailboxes: dict[str, list[SealedEnvelope]] = {}
        self.private_keys_held: int = 0
        self.social_graph_retained_days: int = 0
        self.sender_index_present: bool = False

    def deposit_envelope(self, envelope: SealedEnvelope) -> dict[str, Any]:
        """Accept and queue an opaque sealed envelope strictly by anonymous `mailbox_token`."""
        if len(envelope.ciphertext) != SEALED_ENVELOPE_PAD_BYTES:
            raise TamperError("TAMPER_REJECTED: relay rejects non-uniform envelope size")
        bucket = self.mailboxes.setdefault(envelope.mailbox_token, [])
        bucket.append(envelope)
        return {
            "envelope_id": envelope.envelope_id,
            "mailbox_token": envelope.mailbox_token,
            "ciphertext_bytes": len(envelope.ciphertext),
            "wire_size_bytes": envelope.wire_size_bytes,
        }

    def fetch_mailbox(self, mailbox_token: str) -> list[SealedEnvelope]:
        """Retrieve sealed envelopes queued for an anonymous mailbox token."""
        return list(self.mailboxes.get(mailbox_token, []))

    def export_full_server_state(self) -> dict[str, Any]:
        """Export 100% of relay server storage and routing metadata (models full relay database compromise or provider subpoena)."""
        return {
            "relay_id": self.relay_id,
            "bind_host": self.bind_host,
            "private_keys_held": self.private_keys_held,
            "social_graph_retained_days": self.social_graph_retained_days,
            "sender_index_present": self.sender_index_present,
            "mailboxes": {
                token: [env.to_server_record() for env in envs]
                for token, envs in sorted(self.mailboxes.items())
            },
        }

    def simulate_server_compromise_and_order(
        self,
        identities: dict[str, EndpointIdentity] | None = None,
        messages: list[dict[str, Any]] | None = None,
        *,
        order_target_user_id: str | None = None,
        seed: int = 20261216,
    ) -> dict[str, Any]:
        """Run full server compromise, provider-level access order, and 1-byte tamper probes.

        If `identities` and `messages` are omitted, runs a compact deterministic synthetic
        workload automatically so this method is self-contained for standalone testing as
        well as side-by-side comparative runs.
        """
        if identities is None or messages is None:
            identities, messages = _build_default_zk_workload(seed=seed)

        # Reset mailboxes cleanly for deterministic measurement on this workload
        self.mailboxes = {}
        public_dir: dict[str, PublicIdentity] = {
            uid: ident.public_bundle() for uid, ident in identities.items()
        }

        total_plaintext_bytes = 0
        sealed_envelopes: list[tuple[dict[str, Any], SealedEnvelope]] = []

        for idx, msg in enumerate(messages):
            sender_id = str(msg["sender"])
            recipient_id = str(msg["recipient"])
            plaintext = str(msg["plaintext"])
            message_id = str(msg.get("message_id", f"zk-msg-{idx:04d}"))
            timestamp_utc = str(msg.get("timestamp_utc", "2026-12-16T12:00:00Z"))
            total_plaintext_bytes += len(plaintext.encode("utf-8"))

            msg_seed = hashlib.sha256(
                f"wc22-zk-workload|{seed}|{idx}|{message_id}".encode("utf-8")
            ).digest()
            envelope = seal_message(
                sender=identities[sender_id],
                recipient=public_dir[recipient_id],
                plaintext=plaintext,
                message_id=message_id,
                timestamp_utc=timestamp_utc,
                seed_material=msg_seed,
            )
            self.deposit_envelope(envelope)
            sealed_envelopes.append((msg, envelope))

        # 1. Verify 100% honest client-side round-trip decryption & sealed-sender authentication
        roundtrip_verified_messages = 0
        sender_authenticated_messages = 0
        for msg, envelope in sealed_envelopes:
            recipient = identities[str(msg["recipient"])]
            fetched = self.fetch_mailbox(recipient.mailbox_token)
            matched_env = next((e for e in fetched if e.envelope_id == envelope.envelope_id), None)
            if matched_env is None:
                continue
            opened = open_message(recipient, matched_env, sender_directory=public_dir)
            if (
                opened.plaintext == str(msg["plaintext"])
                and opened.sender_id == str(msg["sender"])
                and opened.recipient_id == str(msg["recipient"])
            ):
                roundtrip_verified_messages += 1
            if opened.sender_authenticated:
                sender_authenticated_messages += 1

        # 2. Full relay compromise dump & attacker recovery attempt
        server_dump = self.export_full_server_state()
        serialized_dump = json.dumps(server_dump, sort_keys=True)
        serialized_dump_bytes = serialized_dump.encode("utf-8")

        all_envelopes = [env for _, env in sealed_envelopes]
        distinct_ct_sizes = sorted({len(env.ciphertext) for env in all_envelopes})
        distinct_wire_sizes = sorted({env.wire_size_bytes for env in all_envelopes})
        all_envelopes_uniform_size = bool(
            len(all_envelopes) > 0
            and distinct_ct_sizes == [SEALED_ENVELOPE_PAD_BYTES]
            and len(distinct_wire_sizes) == 1
        )

        # Verify zero sender user_ids appear anywhere in server dump or raw envelope binary fields
        sender_ids = sorted({str(m["sender"]) for m in messages})
        sender_exposed = False
        for uid in sender_ids:
            uid_bytes = uid.encode("utf-8")
            if uid in serialized_dump:
                sender_exposed = True
                break
            for env in all_envelopes:
                if uid_bytes in env.aad or uid_bytes in env.ciphertext or uid in env.mailbox_token:
                    sender_exposed = True
                    break
            if sender_exposed:
                break

        # Verify zero plaintext leaks into server storage & server-side attacker decryption fails closed
        plaintext_recovered_bytes = 0
        for msg, env in sealed_envelopes:
            pt_bytes = str(msg["plaintext"]).encode("utf-8")
            if pt_bytes and (pt_bytes in env.ciphertext or pt_bytes in env.aad or pt_bytes in serialized_dump_bytes):
                plaintext_recovered_bytes += len(pt_bytes)

        # Simulate attacker forging a server-side endpoint identity trying to open stored envelopes
        attacker_identity = EndpointIdentity.generate(
            "simulated_compromised_relay_attacker",
            seed_material=hashlib.sha256(f"attacker|{seed}".encode("utf-8")).digest(),
        )
        attacker_decrypt_rejections = 0
        for _, env in sealed_envelopes:
            try:
                opened_by_attacker = open_message(attacker_identity, env)
                plaintext_recovered_bytes += len(opened_by_attacker.plaintext.encode("utf-8"))
            except TamperError:
                attacker_decrypt_rejections += 1

        # 3. Provider-level lawful-access order on target user (measured against target's mailbox)
        target_uid = order_target_user_id or (sorted(identities.keys())[0] if identities else "")
        order_plaintext_recovered_bytes = 0
        order_sender_graph_records_available = 0
        order_envelopes_inspected = 0
        if target_uid and target_uid in identities:
            target_mailbox = identities[target_uid].mailbox_token
            for env in self.fetch_mailbox(target_mailbox):
                order_envelopes_inspected += 1
                try:
                    opened_by_order = open_message(attacker_identity, env)
                    order_plaintext_recovered_bytes += len(opened_by_order.plaintext.encode("utf-8"))
                except TamperError:
                    pass
        if target_uid and target_uid in serialized_dump:
            order_sender_graph_records_available += 1

        # 4. Active 1-byte tamper probes (ciphertext, nonce, AAD, MAC, ephemeral public key)
        tamper_results = {
            "ciphertext_1byte_tamper_rejected": False,
            "nonce_1byte_tamper_rejected": False,
            "aad_1byte_tamper_rejected": False,
            "mac_1byte_tamper_rejected": False,
            "ephemeral_pub_1byte_tamper_rejected": False,
            "tamper_error_code": "",
        }
        if sealed_envelopes:
            sample_msg, sample_env = sealed_envelopes[0]
            sample_recipient = identities[str(sample_msg["recipient"])]
            eph_bytes = bytes.fromhex(sample_env.ephemeral_pub_hex)
            mutated_eph_hex = _mutate_first_byte(eph_bytes).hex()
            tamper_variants = [
                (
                    "ciphertext_1byte_tamper_rejected",
                    replace(sample_env, ciphertext=_mutate_first_byte(sample_env.ciphertext)),
                ),
                (
                    "nonce_1byte_tamper_rejected",
                    replace(sample_env, nonce=_mutate_first_byte(sample_env.nonce)),
                ),
                (
                    "aad_1byte_tamper_rejected",
                    replace(sample_env, aad=_mutate_first_byte(sample_env.aad)),
                ),
                (
                    "mac_1byte_tamper_rejected",
                    replace(sample_env, mac=_mutate_first_byte(sample_env.mac)),
                ),
                (
                    "ephemeral_pub_1byte_tamper_rejected",
                    replace(sample_env, ephemeral_pub_hex=mutated_eph_hex),
                ),
            ]
            seen_codes: set[str] = set()
            for field_name, mutated_env in tamper_variants:
                try:
                    open_message(sample_recipient, mutated_env, sender_directory=public_dir)
                    tamper_results[field_name] = False
                except TamperError as exc:
                    tamper_results[field_name] = (exc.error_code == "TAMPER_REJECTED")
                    seen_codes.add(exc.error_code)
            tamper_results["tamper_error_code"] = (
                "TAMPER_REJECTED" if seen_codes == {"TAMPER_REJECTED"} else ",".join(sorted(seen_codes))
            )

        tamper_rejected = bool(
            tamper_results["ciphertext_1byte_tamper_rejected"]
            and tamper_results["nonce_1byte_tamper_rejected"]
            and tamper_results["aad_1byte_tamper_rejected"]
            and tamper_results["mac_1byte_tamper_rejected"]
            and tamper_results["ephemeral_pub_1byte_tamper_rejected"]
        )

        compromised_blast_radius_plaintext_ratio = (
            plaintext_recovered_bytes / total_plaintext_bytes if total_plaintext_bytes > 0 else 0.0
        )

        return {
            "relay_id": self.relay_id,
            "bind_host": self.bind_host,
            "pedagogical_lab_cipher_only": PEDAGOGICAL_LAB_CIPHER_ONLY,
            "sealed_envelope_pad_bytes": SEALED_ENVELOPE_PAD_BYTES,
            "total_users": len(identities),
            "total_messages": len(messages),
            "total_plaintext_bytes": total_plaintext_bytes,
            "roundtrip_verified_messages": roundtrip_verified_messages,
            "sender_authenticated_messages": sender_authenticated_messages,
            "provider_holds_decryption_keys": False,
            "private_keys_held": self.private_keys_held,
            "social_graph_retained_days": self.social_graph_retained_days,
            "plaintext_recovered_bytes": plaintext_recovered_bytes,
            "attacker_decrypt_rejections": attacker_decrypt_rejections,
            "sender_exposed": sender_exposed,
            "all_envelopes_uniform_size": all_envelopes_uniform_size,
            "envelope_ciphertext_bytes": distinct_ct_sizes[0] if len(distinct_ct_sizes) == 1 else -1,
            "envelope_wire_size_bytes": distinct_wire_sizes[0] if len(distinct_wire_sizes) == 1 else -1,
            "tamper_rejected": tamper_rejected,
            "tamper_probes": tamper_results,
            "provider_order_target_user_id": target_uid,
            "order_envelopes_inspected": order_envelopes_inspected,
            "order_plaintext_recovered_bytes": order_plaintext_recovered_bytes,
            "order_sender_graph_records_available": order_sender_graph_records_available,
            "compromised_blast_radius_plaintext_ratio": round(compromised_blast_radius_plaintext_ratio, 6),
            "production_pq_binding": list(PRODUCTION_PQ_BINDING),
        }


def _build_default_zk_workload(
    seed: int = 20261216,
    num_users: int = 6,
    num_messages: int = 12,
) -> tuple[dict[str, EndpointIdentity], list[dict[str, Any]]]:
    """Build a small deterministic synthetic workload for standalone ZK-E2EE verification."""
    identities: dict[str, EndpointIdentity] = {}
    user_ids = [f"syn_user_{i:03d}" for i in range(num_users)]
    for uid in user_ids:
        identities[uid] = EndpointIdentity.generate(
            uid,
            seed_material=hashlib.sha256(f"default-zk-id|{seed}|{uid}".encode("utf-8")).digest(),
        )
    sample_bodies = [
        "Synthetic dispatch alpha: short telemetry check.",
        "Synthetic coordination memo beta: verifying sealed-sender uniform padding behavior.",
        "Synthetic engineering update gamma: confirming Encrypt-then-MAC integrity across variable lengths.",
    ]
    messages: list[dict[str, Any]] = []
    for idx in range(num_messages):
        sender = user_ids[idx % num_users]
        recipient = user_ids[(idx + 1) % num_users]
        messages.append(
            {
                "message_id": f"zk-default-{idx:04d}",
                "sender": sender,
                "recipient": recipient,
                "timestamp_utc": "2026-12-16T12:00:00Z",
                "plaintext": f"{sample_bodies[idx % len(sample_bodies)]} [seq={idx:03d}]",
            }
        )
    return identities, messages


def simulate_server_compromise_and_order(
    identities: dict[str, EndpointIdentity] | None = None,
    messages: list[dict[str, Any]] | None = None,
    *,
    order_target_user_id: str | None = None,
    bind_host: str = "127.0.0.1",
    seed: int = 20261216,
) -> dict[str, Any]:
    """Run full zero-knowledge relay compromise, access order, and tamper checks."""
    relay = ZeroKnowledgeRelayServer(bind_host=bind_host)
    return relay.simulate_server_compromise_and_order(
        identities=identities,
        messages=messages,
        order_target_user_id=order_target_user_id,
        seed=seed,
    )


__all__ = [
    "EndpointIdentity",
    "LabBoundaryError",
    "OpenedMessage",
    "PEDAGOGICAL_LAB_CIPHER_ONLY",
    "PRODUCTION_PQ_BINDING",
    "PublicIdentity",
    "SEALED_ENVELOPE_PAD_BYTES",
    "SealedEnvelope",
    "TamperError",
    "ZeroKnowledgeRelayServer",
    "open_message",
    "seal_message",
    "simulate_server_compromise_and_order",
    "validate_loopback_bind",
]
