# C-22 Sovereign Lab

An open, zero-dependency, read-only **December 2026 Post-Quantum Lockdown Posture Auditor**, **15-Minute Self-Defense Playbook**, **Isolated Bill C-22 (Part 2 SAAIA) vs. Server-Blind E2EE Lab**, and **Source-Grounded Canada Gazette Part I Technical Brief**.

> **Hard Lawful, Defensive & Cryptographic Boundaries:**
> - **100% isolated own-hardware lab (`LOCAL_LAB_ONLY = True`, `EXTERNAL_TARGETS_ALLOWED = False`):** Never scans, probes, or touches any live government, ISP, or Electronic Service Provider system.
> - **Pedagogical lab cipher only (`PEDAGOGICAL_LAB_CIPHER_ONLY = True`):** The side-by-side relay demo in `sovereign_lab/zk_e2ee.py` uses pure-stdlib classical RFC 3526 2048-bit DH + SHA-256-CTR + HMAC strictly as a zero-dependency **server-blind E2EE** architectural model (showing server storage holds zero plaintext—*not* post-quantum and *not* a cryptographic zero-knowledge proof system like zk-SNARKs). Its `0`-byte result is a deterministic model check over the mock relay dump, not a formal proof of production crypto; production hardening uses audited NIST `FIPS 203`/`204`/`205`, `age` ML-KEM-768, and Signal `PQXDH + SPQR`.
> - **Zero bots or form-letter spam (`AUTOMATED_SUBMISSIONS_ALLOWED = False`):** Public-comment helper enforces original, manually submitted human comments (`>= 60` words, anti-boilerplate containment & Jaccard check).
> - **Strictly read-only posture auditing (`DESTRUCTIVE_HOST_CHANGES_ALLOWED = False`):** Audits your Mac/Linux host read-only and emits explicit commands for your manual review—never mutates SSH, firewall, disk, or VPN settings silently.
> - **100% pure Python `>=3.9` standard library (`dependencies = []`):** Auditable offline in minutes with zero third-party packages.

---

## 15-Minute Sovereign Lockdown Guide (macOS, Linux & Mobile)

Canada's **Bill C-22** received **Royal Assent on December 16, 2026** (*Statutes of Canada 2026, c. 34*), with Part 2 (SAAIA) coming into force on a date fixed by the Governor in Council—making the upcoming **Canada Gazette Part I** regulatory consultation the live track. Part 2 centers on **provider-held keys**, **centralized access portals**, and **up to 180-day metadata stores**—the exact attack surface compromised in the 2024 Salt Typhoon telecom intrusions. Under Bill C-22 s. 2(4), service providers cannot be compelled to decrypt **user-held end-to-end encryption** they do not hold keys for. Meanwhile, reported December 2, 2026 classical-cryptography warnings reinforced accelerating migration onto finalized **NIST Post-Quantum Cryptography (`FIPS 203 ML-KEM`, `FIPS 204 ML-DSA`, `FIPS 205 SLH-DSA`)** *(see [Section 7 of the Technical Brief](docs/C22_TECHNICAL_THREAT_MODEL_AND_GAZETTE_BRIEF.md#7-unconfirmed--withheld-technical-details--methodology-limitations) for withheld technical details and source-verification caveats)*.

Run the read-only local posture auditor first to see your machine's real gaps:
```bash
git clone https://github.com/lanius403/c22-sovereign-lab.git
cd c22-sovereign-lab
python3 -I bin/sovereign-lab.py audit-local --pretty
```

Then close the highest-impact gaps (full lockout-safe commands in [docs/PQ_LOCKDOWN_REMEDIATION_PLAYBOOK.md](docs/PQ_LOCKDOWN_REMEDIATION_PLAYBOOK.md)):

| Time | Layer | What to Do | Why It Matters |
| :--- | :--- | :--- | :--- |
| **2 min** | **macOS / Linux SSH** | Pin hybrid PQ KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) **first** in `~/.ssh/config` and `/etc/ssh/sshd_config.d/00-pq-hardening.conf` (`PasswordAuthentication no`). | Modern macOS OpenSSH `10.x` still defaults classical `ecdh-sha2-nistp256` first unless pinned. |
| **1 min** | **Host Firewall & Listeners** | macOS: `sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on --setstealthmode on` + turn **AirPlay Receiver Off** (`*:5000`, `*:7000`). Ubuntu: `ufw default deny incoming` + allow only `tailscale0` (never set `ListenAddress` to a Tailscale IP without systemd boot ordering!). | Eliminates unsolicited inbound probes on untrusted Wi-Fi/LAN without risking boot-time SSH lockout. |
| **3 min** | **Private Mesh (`Tailnet Lock`)** | Initialize Tailscale **Tailnet Lock** with **at least 2 signing devices** (`--gen-disablements 3`, no support escrow key) and save the 3 disablement secrets in an encrypted password manager / safe. | Cryptographically prevents a compromised or compelled coordination plane from silently injecting a rogue peer. |
| **2 min** | **Encrypted DNS & ISP Metadata** | In Tailscale Admin Console -> DNS: add **Quad9** (Swiss non-profit, zero-PII logging; Mullvad retired public `dns.mullvad.net` on Nov 2, 2026 and sponsors Quad9) + **Override DNS servers = ON**. For general browsing IP/timing privacy, add a multi-hop PQ VPN with traffic padding (e.g., Mullvad Quantum-Resistant WireGuard + DAITA + Multihop) + browser ECH. | Stops plaintext router/ISP UDP/53 domain logging and blinds ISP destination-IP and packet-timing correlation. |
| **3 min** | **Client-Side Encrypted Cloud & Backups** | `brew install age restic` -> generate a native **`age v1.4+` ML-KEM-768** key (`age1pq1...`) and encrypt sensitive archives locally before touching any cloud bucket. On Apple devices, enable **Apple Advanced Data Protection (ADP)** for iCloud + **iCloud Private Relay**. | Ensures **provider-side** breaches or subpoenas of provider-held ciphertext recover `0` plaintext bytes (endpoint compromise or direct device compulsion still exposes plaintext). |
| **4 min** | **Comms & Phishing Resistance** | Move sensitive voice/text off carrier SMS to **Signal** (`PQXDH + SPQR` post-quantum ratchet + **Sealed Sender** + **Registration Lock**; or **SimpleX Chat** for zero-identifier messaging). Pair two **FIDO2 hardware security keys** (primary + offline backup) on GitHub, email, IdP, and password manager. | Closes the carrier CALEA/SMS wiretap layer and blocks credential phishing. |

---

## CLI & Verification Quickstart

```bash
# 1. Print frozen schema_version and gate_contract_sha256 digest
python3 -I bin/sovereign-lab.py contract-hash

# 2. Run isolated Mock Lawful-Access Gateway vs. Server-Blind E2EE model comparison (pedagogical lab cipher)
python3 -I bin/sovereign-lab.py run-lab --pretty

# 3. Run strictly read-only December 2026 PQ Lockdown posture audit on this host
python3 -I bin/sovereign-lab.py audit-local --pretty

# 4. Evaluate all seven frozen gates S1-S7 (uses deterministic synthetic S4 self-check by default; pass --live-posture to gate on this host)
python3 -I bin/sovereign-lab.py verify-all --pretty

# 5. Draft & validate an authentic, original Canada Gazette Part I comment locally
python3 -I bin/sovereign-lab.py draft-comment --list-templates --pretty

# 6. Install staged-index pre-commit guard, run mechanical coherence gate (INV1-INV14), and run pytest with a fresh --basetemp
bash pipeline/install_hooks.sh
python3 pipeline/check_coherence.py
PYTEST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/sovereign-lab-pytest-XXXXXX")"
PYTHONPATH=. python3 -m pytest tests --basetemp "$PYTEST_TMP" -v
```

---

## Key Documents
- [BUILD_FRAME.md](BUILD_FRAME.md) — Frozen specification authority & `S1`–`S7` validation gates
- [GOVERNANCE.md](GOVERNANCE.md) — Lawful research & cryptography governance rules
- [CONTRIBUTING.md](CONTRIBUTING.md) — Safety boundaries & verification workflow for contributors
- [docs/C22_TECHNICAL_THREAT_MODEL_AND_GAZETTE_BRIEF.md](docs/C22_TECHNICAL_THREAT_MODEL_AND_GAZETTE_BRIEF.md) — Balanced, source-grounded technical threat model & Canada Gazette Part I consultation brief
- [docs/PQ_LOCKDOWN_REMEDIATION_PLAYBOOK.md](docs/PQ_LOCKDOWN_REMEDIATION_PLAYBOOK.md) — Full December 2026 Post-Quantum Zero-Knowledge hardening playbook for macOS & Ubuntu 24.04 Linux servers
- [LICENSE](LICENSE) — MIT License
