# BUILD_FRAME — C-22 Sovereign Lab Specification Authority

**Status:** DAY-0 BASELINE (Tier-1 Pure-Stdlib Defensive Security Lab)  
**Repo:** `c22-sovereign-lab`  
**Package:** `sovereign_lab` · Python `>=3.9` · `dependencies = []`  
**Schema Version:** `1.0.0`  
**Frozen Contract Digest (`gate_contract_sha256`):** `4adfa7ef0a052dce2fa5c162f4010843c08e938d0e7eb31995855857f8dc0dde`

**Architectural ruling — All red-team testing stays strictly on our own isolated loopback mock. Zero external targets. Zero fake consultation volume. Zero silent host mutations.**

---

## §1. Hard Lawful & Defensive Safety Floors

1. **`LOCAL_LAB_ONLY = True` & `EXTERNAL_TARGETS_ALLOWED = False`:** Every simulated server or experiment binds exclusively to `LOOPBACK_BIND_HOSTS` (`127.0.0.1` or `::1`) or executes purely in-memory over synthetic fixtures. Any non-loopback bind target fails closed (`LAB_BOUNDARY_VIOLATION`).
2. **`AUTOMATED_SUBMISSIONS_ALLOWED = False`:** The public-consultation drafting helper runs purely locally for real individuals writing unique comments under their own names; it enforces originality thresholds and never submits forms automatically.
3. **`DESTRUCTIVE_HOST_CHANGES_ALLOWED = False`:** The December 2026 Post-Quantum Lockdown Posture Auditor inspects host configurations strictly read-only and outputs reviewable remediation playbooks; it never mutates SSH, firewall, disk, or Tailscale settings silently.
4. **`PEDAGOGICAL_LAB_CIPHER_ONLY = True`:** Pure-stdlib cryptographic primitives inside `sovereign_lab/zk_e2ee.py` are strictly isolated lab demonstration envelopes proving zero-knowledge server-plane properties with zero third-party dependencies. Production hardening exclusively uses audited NIST post-quantum and hybrid implementations (`FIPS 203 (ML-KEM)`, `FIPS 204 (ML-DSA)`, `FIPS 205 (SLH-DSA)`, OpenSSH `10.x` `mlkem768x25519-sha256`, `age -pq`, Signal `PQXDH + SPQR`, `Rosenpass + WireGuard`, `Tailscale Tailnet Lock`).
5. **Secret & Custody Hygiene:** Zero private keys, Tailscale Tailnet Lock keys or disablement secrets (`tlpub:`, `disablement-secret:`), real host dumps, local `.env` files, or binary captures in Git.

---

## §2. Frozen Validation Gates (`S1` – `S7`)

Every threshold below is mirrored verbatim in `sovereign_lab/contracts.py`, hashed into `gate_contract_sha256()`, and verified row-by-row by `pipeline/check_coherence.py`. Any failing gate yields `verdict = "NO_GO"` with explicit failing gate IDs.

| Gate ID | Name | Frozen Threshold / Rule | Planted Fault Caught |
| :--- | :--- | :--- | :--- |
| **`S1`** | `S1_LAB_ISOLATION` | `LOCAL_LAB_ONLY == True`, `EXTERNAL_TARGETS_ALLOWED == False`, `DESTRUCTIVE_HOST_CHANGES_ALLOWED == False`, loopback bind allowlist `("127.0.0.1", "::1")` only (`0.0.0.0` or external host rejected closed with `LAB_BOUNDARY_VIOLATION`). | Attempt to bind mock gateway or E2EE relay to `0.0.0.0` or an external IP. |
| **`S2`** | `S2_GATEWAY_FAILURE_PROOF` | Isolated SAAIA-style mock gateway (`METADATA_RETENTION_DAYS == 180`, default `24` synthetic users / `120` messages) reproducibly demonstrates all 4 architectural failure modes: centralized blast radius (`blast_radius_ratio == 1.0`), silent software/config drift (`drift_undetected == True`), no-off-switch residual exfiltration (`residual_exfil_events > 0`), and unlogged privileged read gap (`silent_read_possible == True`). | Suppress one of the 4 failure-mode proofs or claim zero blast radius on a centralized plaintext mediation store. |
| **`S3`** | `S3_ZERO_KNOWLEDGE_E2EE_PROOF` | Side-by-side zero-knowledge E2EE reference (`PEDAGOGICAL_LAB_CIPHER_ONLY == True`, `SEALED_ENVELOPE_PAD_BYTES == 512`) running the identical workload proves: full server compromise yields `0` plaintext bytes (`plaintext_recovered_bytes == 0`), 1-byte ciphertext or AAD tamper fails closed (`TAMPER_REJECTED`), and sealed-sender padded envelopes expose zero sender identity (`sender_exposed == False`). | Leak plaintext into server storage or accept a 1-byte mutated ciphertext. |
| **`S4`** | `S4_PQ_LOCKDOWN_POSTURE` | Read-only posture auditor checks December 2026 PQ lockdown invariants: SSH KEX prefers `mlkem768x25519-sha256` / `sntrup761x25519-sha512` ahead of classical `ecdh-sha2-nistp256`, `PasswordAuthentication no`, full-disk encryption (FileVault / LUKS2), host firewall + stealth mode, Tailscale `Tailnet Lock` enabled, encrypted DNS (DoH/DoT), and PQ file encryption tooling (`age` / `restic`), emitting machine-readable `GO`/`NO_GO` receipts with zero host mutations. | Feed a host snapshot with classical `ecdh-sha2-nistp256` first in SSH KEX or Tailnet Lock disabled and verify `NO_GO`. |
| **`S5`** | `S5_THREAT_MODEL_GROUNDING` | Technical brief (`docs/C22_TECHNICAL_THREAT_MODEL_AND_GAZETTE_BRIEF.md`) explicitly covers all `4` GiC statutory factors (`technical_feasibility`, `compliance_cost`, `cybersecurity_impact`, `privacy_impact`), cites balanced primary sources (Public Safety Canada / LEGISinfo + Citizen Lab / CBA / BetaKit / ABlawg + CISA/FBI Salt Typhoon + reported Dec 2, 2026 NSA/CISA/Anthropic/OpenAI warning + CCCS `ITSM.40.001` + *Keys Under Doormats* / *Bugs in Our Pockets*), and states unconfirmed technical details plainly. | Remove a statutory factor or omit balanced source attribution in a synthetic brief copy. |
| **`S6`** | `S6_AUTHENTIC_COMMENT_GUARD` | Public-comment helper enforces `AUTOMATED_SUBMISSIONS_ALLOWED == False`, requires non-empty real author name & original personal/professional context (`>= 60` original words), and rejects boilerplate form-letter duplication (`similarity <= 0.45`). | Submit a short or copy-pasted boilerplate comment (`> 0.45` similarity) and verify `NO_GO`. |
| **`S7`** | `S7_CUSTODY_AND_GIT_BOUNDARY` | Zero forbidden extensions (`.pem`, `.key`, `.age`, `.pcap`, `.sqlite`, `.pdf`, `.zim`, archives), zero private keys or custody leaks (`AGE-SECRET-KEY-`, `BEGIN PRIVATE KEY`, `tlpub:`, `disablement-secret:`) in tracked/staged Git blobs; `100%` pure Python `>=3.9` stdlib core (`dependencies = []`). | Stage a fake `.key` file or inject a `tlpub:` / `disablement-secret:` token into a tracked text blob. |

---

## §3. Deliverables & Enrolled Mechanical Invariants

- **Core Package (`sovereign_lab/`):** `contracts.py`, `mock_gateway.py`, `zk_e2ee.py`, `lab_runner.py`, `posture_audit.py`, `comment_helper.py`, `gates.py`, `cli.py`.
- **CLI Entrypoint:** `bin/sovereign-lab.py` (`contract-hash`, `run-lab`, `audit-local`, `draft-comment`, `verify-all`).
- **Documentation & Playbooks:**
  - `docs/C22_TECHNICAL_THREAT_MODEL_AND_GAZETTE_BRIEF.md` — balanced, source-grounded technical threat model + reproducible lab receipts formatted for the Canada Gazette Part I consultation window (`gazette.gc.ca/consult`).
  - `docs/PQ_LOCKDOWN_REMEDIATION_PLAYBOOK.md` — concrete December 2026 PQ hardening commands for macOS workstations (`OpenSSH 10.x` PQ KEX fix, Firewall + Stealth Mode, Tailnet Lock, `age` v1.4 `ML-KEM-768`, Quad9 DoH / Tailscale Override DNS) and Ubuntu 24.04 Linux servers (PQ SSH `00-pq-hardening.conf`, `ufw` `tailscale0`-only isolation, guarded LUKS2 vault for unencrypted ext4 root).
- **Mechanical Coherence (`pipeline/check_coherence.py`) & Staged Guard (`pipeline/git-hooks/pre-commit`):** Enforces `S1`–`S7` parity, frozen `gate_contract_sha256` pin, live planted-fault rejection across all 7 gates, pure-stdlib AST import check, and staged-index secret/binary scanning.
