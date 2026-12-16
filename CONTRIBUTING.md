# Contributing to C-22 Sovereign Lab

Contributions that strengthen defensive post-quantum hardening, improve read-only posture auditing across macOS/Linux distributions, tighten reproducible lab experiments, or add verified primary-source citations to the technical brief are welcome.

## Hard Non-Negotiable Safety Rules
1. **Isolated Own-Hardware Lab Only (`LOCAL_LAB_ONLY = True`, `EXTERNAL_TARGETS_ALLOWED = False`):** Never add network clients, scanners, or probes targeting any external government, ISP, telecommunications, or third-party Electronic Service Provider infrastructure. All simulations bind strictly to loopback (`127.0.0.1` / `::1`) or run in-memory over synthetic fixtures.
2. **No Automated Submissions or Form-Letter Spam (`AUTOMATED_SUBMISSIONS_ALLOWED = False`):** Never add bots, scrapers, or auto-submission flows for public consultations.
3. **Strictly Read-Only Posture Auditing (`DESTRUCTIVE_HOST_CHANGES_ALLOWED = False`):** `sovereign_lab/posture_audit.py` must inspect host state strictly read-only and emit operator-reviewed commands rather than mutating host settings silently.
4. **Pure Python `>=3.9` Standard Library Core (`dependencies = []`):** Zero third-party packages inside `sovereign_lab/`.
5. **Zero Secrets, Personal Paths, or Private IPs in Git:** Never commit private keys, Tailnet Lock signing keys (`tlpub:`), disablement secrets (`disablement-secret:`), local home paths (`/Users/<name>/`, `/home/<name>/`), or real LAN/Tailscale IP addresses. Use placeholders (`<SERVER_TAILSCALE_IP>`) or RFC 5737 test ranges (`198.51.100.x`, `203.0.113.x`).

## Local Verification Workflow
Install the staged-index `pre-commit` guard before making commits:
```bash
bash pipeline/install_hooks.sh
python3 pipeline/check_coherence.py
PYTEST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/sovereign-lab-pytest-XXXXXX")"
PYTHONPATH=. python3 -m pytest tests --basetemp "$PYTEST_TMP" -v
```
Never bypass the hook with `--no-verify`. If you intentionally update any frozen constant in `sovereign_lab/contracts.py`, update `BUILD_FRAME.md`, `docs/C22_TECHNICAL_THREAT_MODEL_AND_GAZETTE_BRIEF.md`, and the pinned `gate_contract_sha256` digest together so `INV3` passes cleanly.
