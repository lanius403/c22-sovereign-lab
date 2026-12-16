# GOVERNANCE — `c22-sovereign-lab`

## Scope & Authority
This is an open, pure-stdlib defensive security engineering and public-policy evidence repository.

## Frozen Authority Rules
1. **Lawful Research Boundary:** All architectural red-teaming is strictly confined to our own synthetic mock lawful-access gateway (`sovereign_lab/mock_gateway.py`) and zero-knowledge E2EE reference (`sovereign_lab/zk_e2ee.py`).
2. **Balanced, Source-Grounded Policy Record:** Technical briefs and consultation submissions must cite primary public sources (Parliament of Canada LEGISinfo, Public Safety Canada, CISA/FBI, NSA/ONCD, NIST, Canadian Centre for Cyber Security, peer-reviewed / arXiv literature) and accurately represent both official statutory rationale and independent cybersecurity/privacy critiques.
3. **Honest Cryptography Labeling:** Pure-stdlib lab primitives inside `sovereign_lab/zk_e2ee.py` are strictly marked `PEDAGOGICAL_LAB_CIPHER_ONLY = True` for reproducible architectural demonstrations. Production lockdown playbooks exclusively recommend audited NIST post-quantum and hybrid standards (`OpenSSH 10.x mlkem768x25519-sha256`, `age -pq` ML-KEM-768, `Signal PQXDH + SPQR`, `Rosenpass + WireGuard`, `Tailscale Tailnet Lock`, FIDO2 hardware keys).
4. **No Silent Host Mutations:** Host hardening steps are emitted as explicit, reviewable operator commands—never silently applied by automated tests or auditors.
5. **Change Control:** Any modification to frozen safety floors or `S1`–`S7` thresholds requires updating `BUILD_FRAME.md`, `sovereign_lab/contracts.py`, and the pinned `gate_contract_sha256` digest verified by `pipeline/check_coherence.py`.
