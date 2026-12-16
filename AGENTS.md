# AGENTS.md — Hard Lawful & Custody Rules for `c22-sovereign-lab`

1. **ISOLATED OWN-HARDWARE LAB ONLY (`LOCAL_LAB_ONLY = True`, `EXTERNAL_TARGETS_ALLOWED = False`):**
   - NEVER scan, probe, test, or interact with any live government, telecommunications, ISP, or third-party Electronic Service Provider system.
   - All mock gateway and zero-knowledge E2EE simulations MUST bind exclusively to loopback (`127.0.0.1` / `::1`) or run in-memory over synthetic fixtures.
   - Treat the Government of Canada Coordinated Vulnerability Disclosure program (`hackerone.com/tbs-sct`) as strictly out-of-scope here (read-only reference only).
2. **NO AUTOMATED OR FAKE PUBLIC CONSULTATION SUBMISSIONS (`AUTOMATED_SUBMISSIONS_ALLOWED = False`):**
   - The public-comment helper drafts unique, author-owned text locally for manual review and submission by real individuals under their own names. Never build bots, scrapers, auto-submitters, or duplicate form-letter generators.
3. **READ-ONLY HOST POSTURE AUDITING (`DESTRUCTIVE_HOST_CHANGES_ALLOWED = False`):**
   - The PQ lockdown posture auditor inspects host security configuration read-only and outputs remediation playbooks for explicit operator review. Never silently mutate `/etc/ssh`, system firewalls, disks, or Tailscale lock state.
4. **STRICT SECRET HYGIENE & NON-DESTRUCTIVE TEST RULES:**
   - NEVER commit private keys, real Tailscale Tailnet Lock keys (`tlpub:`, `tlpriv:`, `nlpriv:`, `disablement-secret:`), real host IP inventories, `.env` files, or binary dumps into Git.
   - Never silently overwrite or delete uncommitted user files; always pass a fresh, unique `--basetemp` directory (`mktemp -d`) to every `pytest` run.
5. **NO `--no-verify`:** Always commit through the installed staged-index `pre-commit` guard (`pipeline/git-hooks/pre-commit`).
