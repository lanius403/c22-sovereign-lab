# December 2026 Post-Quantum Zero-Knowledge Hardening Playbook

**Scope:** Operator-reviewed defensive remediation playbook for **macOS Workstations (Apple Silicon / Intel)**, **Linux Servers (Ubuntu 24.04 LTS)**, private mesh networking, encrypted backups, and end-to-end communications.  
**Posture Gate Reference:** `c22-sovereign-lab` frozen gate `S4_PQ_LOCKDOWN_POSTURE` (`DESTRUCTIVE_HOST_CHANGES_ALLOWED = False`)  
**Standards Baseline:** NIST `FIPS 203 (ML-KEM)`, `FIPS 204 (ML-DSA)`, `FIPS 205 (SLH-DSA)`, OpenSSH `10.x`, `age` v1.4 (`ML-KEM-768 + X25519`), Signal `PQXDH + SPQR`, Tailscale `Tailnet Lock`, WireGuard + `Rosenpass`, Quad9 DoH, TLS 1.3 `X25519MLKEM768` + ECH.  
**Date:** December 16, 2026  

---

## 0. Operator Safety Floor & Threat Context

### Why Act Now (December 2026 Threat Baseline)
1. **December 2, 2026 Classical Cryptography Warnings *(details withheld; see [Brief §7](C22_TECHNICAL_THREAT_MODEL_AND_GAZETTE_BRIEF.md#7-unconfirmed--withheld-technical-details--methodology-limitations))*:** Reported independent findings by frontier AI laboratories regarding legacy classical cryptography, paired with accelerated **NIST Post-Quantum Cryptography (PQC)** transition guidance (`FIPS 203 ML-KEM`, `FIPS 204 ML-DSA`, `FIPS 205 SLH-DSA`), reinforce moving off classical-only key exchange (`ecdh-sha2-nistp256`, classical `X25519`) immediately to defend against Harvest-Now-Decrypt-Later (HNDL) collection. *(Exact mathematical details remain withheld; verify current primary NIST, CISA, and CCCS bulletins directly.)*
2. **Assume Network & Provider Exposure:** Following the 2024 **Salt Typhoon** intrusions into telecommunications lawful-intercept infrastructure, CISA and the FBI advised migrating sensitive traffic onto audited end-to-end encryption (E2EE) with hardware-backed MFA. Under Canada's Bill C-22 (s. 2(4)), only **user-held encryption** sits outside provider decryption compulsion; provider-held cloud storage and unencrypted network metadata remain structurally exposed.

### Hard Operational Guardrails
- **Manual Review Only (`DESTRUCTIVE_HOST_CHANGES_ALLOWED = False`):** Automated scripts in this repository audit posture strictly read-only. Every command below must be reviewed and executed deliberately by the operator—keep an active secondary terminal open whenever modifying SSH or firewall rules.
- **Zero Secrets in Git:** All host addresses and key identifiers below use clean placeholders (`<SERVER_TAILSCALE_IP>`, `<SERVER_USER>`, `<WORKSTATION_SIGNING_KEY>`, `<SERVER_SIGNING_KEY>`). Never commit real private keys, Tailnet Lock signing keys, disablement secrets, real IP inventories, or identity files to version control.

### Representative December 2026 Posture Gap Templates

*(Generic example baseline gaps observed on typical macOS OpenSSH 10.x workstations and Ubuntu 24.04 Linux hosts—never commit a live host vulnerability inventory to version control.)*

| Priority | Example Host / Layer | Representative Baseline Gap | Target Hardened Invariant (`S4_PQ_LOCKDOWN_POSTURE`) |
| :--- | :--- | :--- | :--- |
| **P0** | macOS Workstation SSH Client | OpenSSH `10.x` negotiating classical `ecdh-sha2-nistp256` ahead of PQ KEX | `mlkem768x25519-sha256` / `sntrup761x25519-sha512` strictly FIRST in `~/.ssh/config` |
| **P0** | macOS Workstation Host Network | Application Firewall / Stealth Mode off; wildcard AirPlay Receiver (`*:5000`, `*:7000`) listening | `socketfilterfw` ON + Stealth Mode ON; AirPlay Receiver disabled (`0` wildcard binds) |
| **P0** | Tailscale Mesh Control Plane | Tailnet Lock disabled (control plane trusted unconditionally for node keys) | Tailnet Lock ENABLED with multi-key signing quorum + offline disablement backup |
| **P1** | Cloud Storage & Backups | Missing client-side PQ file encryption (`age -pq` / `restic`) before cloud sync | `age -pq` (`age1pq1...` verified recipient) + `restic` zero-plaintext uploads + restore drill |
| **P1** | DNS & Web Transport | Plaintext UDP/53 queries visible to local router/ISP | DoH/DoT Encrypted DNS profile + TLS 1.3 `X25519MLKEM768` + ECH |
| **P1** | Linux Server (Ubuntu 24.04) | `sshd` reachable on non-tailnet interfaces; classical KEX allowed; unencrypted `ext4` root | `ufw` restricts inbound traffic strictly to `tailscale0`; `00-pq-hardening.conf` enforces `sntrup761`; LUKS2 + `age` vault |
| **P2** | Auth, Messaging & Drift | Single-factor / non-hardware SSH & web auth; manual-only drift checks | FIDO2 hardware key pair (`ed25519-sk`), Signal (`PQXDH+SPQR`), scheduled `audit-local` |

---

## Priority 0 — Fix Today (Immediate High-Impact)

### P0.1 — Fix macOS OpenSSH `10.x` Client KEX Ordering

**Why:** Even when macOS ships modern OpenSSH `10.x` with native hybrid post-quantum key exchange (`mlkem768x25519-sha256` and `sntrup761x25519-sha512`), client defaults or host stanzas that allow legacy classical algorithms first can silently downgrade connections to `ecdh-sha2-nistp256`.

**Step 1 — Back up your existing `~/.ssh/config` safely before editing (verified before proceeding):**
```bash
(
  set -euo pipefail
  mkdir -p ~/.ssh && chmod 700 ~/.ssh
  if [[ -f ~/.ssh/config ]]; then
    BACKUP="$HOME/.ssh/config.bak.$(date +%Y%m%d-%H%M%S)"
    cp -a ~/.ssh/config "$BACKUP"
    test -s "$BACKUP" && echo "Verified backup: $BACKUP"
  fi
)
```
*(Rollback at any time using the verified backup path printed above: `cp -a ~/.ssh/config.bak.<TIMESTAMP> ~/.ssh/config`.)*

**Step 2 — Verify which PQ KEX algorithms your macOS SSH binary supports:**
```bash
ssh -V
ssh -Q kex | grep -E 'mlkem|sntrup'
```

**Step 3 — Prepend strict PQ-first KEX ordering in `~/.ssh/config`:**
Add the following block at the **top** of `~/.ssh/config` (OpenSSH uses a *first-match-wins* rule, so putting `KexAlgorithms` at the top ensures no lower `Host *` block overrides it with classical `ecdh-sha2-nistp256`). Keep your own infrastructure **strict PQ-only**, and allow an explicit fallback on `Host *` only if you regularly connect to legacy external servers (or keep `Host *` strict PQ-only and add explicit per-host blocks above it):

```sshconfig
# --- December 2026 Post-Quantum SSH Baseline (macOS Workstation) ---
Host linux-tailnet
    HostName <SERVER_TAILSCALE_IP>
    User <SERVER_USER>
    Port 22
    # Enforce hybrid post-quantum key exchange ONLY for sovereign hosts
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com
    PubkeyAuthentication yes
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    IdentitiesOnly yes
    ForwardAgent no

Host *
    # PQ-first KEX ordering (retains curve25519-sha256 fallback only for older peers; drops ecdh-sha2-nistp256)
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
    Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
    MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    HashKnownHosts yes
    ServerAliveInterval 60
    ServerAliveCountMax 3
```

> **Note for Existing `Include` Directives:** If your `~/.ssh/config` starts with a top-level `Include` directive from a container/VM tool, keep that `Include` line at the very top above all `Host` blocks.

**Step 4 — Verify resolved configuration and live negotiated KEX:**
```bash
# Confirm effective KexAlgorithms order before connecting
ssh -G linux-tailnet | grep -E '^(kexalgorithms|passwordauthentication|identitiesonly)'

# Confirm actual wire-level PQ KEX negotiation AND authenticated login against your Ubuntu server
# (set -o pipefail ensures SSH auth failure exit 255 fails closed; grep requires PQ mlkem/sntrup, never classical ecdh-sha2-nistp256)
(
  set -euo pipefail
  ssh -vvv -o BatchMode=yes linux-tailnet true 2>&1 | grep -iE 'kex: algorithm: (mlkem|sntrup)'
)
```
**Expected output:** `debug1: kex: algorithm: mlkem768x25519-sha256` (when peer runs OpenSSH `10.x`) or `sntrup761x25519-sha512@openssh.com` (against Ubuntu 24.04's current OpenSSH `9.6p1` server).

---

### P0.2 — Enable macOS Application Firewall + Stealth Mode & Silence AirPlay Listeners

**Why:** On default macOS installations, the Application Firewall and Stealth Mode are often disabled and ControlCenter's AirPlay Receiver binds wildcard ports (`*:5000` and `*:7000`), needlessly exposing network attack surface on shared Wi-Fi or untrusted LANs.

**Step 1 — Enable Application Firewall, Stealth Mode, and Logging:**
```bash
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setloggingmode on
```

**Step 2 — Verify Firewall & Stealth Mode state:**
```bash
/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate
/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode
```
**Expected output:** `Firewall is enabled. (State = 1)` and `Stealth mode enabled`.

**Step 3 — Disable Wildcard AirPlay Receiver Listeners (`*:5000`, `*:7000`):**
1. Open **System Settings -> General -> AirDrop & Handoff**.
2. Toggle **AirPlay Receiver** to **Off** (and set **AirDrop** to **Receiving Off** or **Contacts Only**).
3. Verify zero wildcard listeners remain on TCP `5000` / `7000`:
```bash
sudo lsof -nP -iTCP:5000,7000 -sTCP:LISTEN
```
**Expected output:** Empty output (no `ControlCenter` wildcard binds on `*:5000` or `*:7000`).

---

### P0.3 — Enable Tailscale Tailnet Lock Across Workstation + Linux Server + Offline Backup

**Why:** Without **Tailnet Lock**, peers implicitly trust Tailscale's coordination plane to distribute valid WireGuard public keys. Enabling Tailnet Lock enforces cryptographic signing by operator-controlled signing keys so neither a compromised coordination server nor a compelled third party can silently inject a rogue peer into your mesh.

> **CRITICAL LOCKOUT-PREVENTION RULE:** Never initialize Tailnet Lock with only a single signing key on one laptop! If that laptop is lost or wiped, you cannot sign new devices without an offline disablement secret or second signing key. Always initialize with **at least TWO independent signing keys** (e.g., macOS Workstation + Linux Server) **AND** generate and store **3 offline disablement secrets** before proceeding. Do **not** pass `--gen-disablement-for-support` if you want zero third-party disablement escrow.

**Step 1 — Pre-flight check on BOTH Workstation and Linux Server:**
Run on **Workstation**:
```bash
tailscale status
tailscale lock status
```
Record the printed public Tailnet Lock signing key locally (do NOT commit to Git) as `<WORKSTATION_SIGNING_KEY>`.

Run on **Linux Server** (over SSH):
```bash
tailscale status
tailscale lock status
```
Record the printed public signing key as `<SERVER_SIGNING_KEY>`.

*(Optional extra resilience: if you maintain an offline recovery Linux/macOS device, collect `<OFFLINE_BACKUP_SIGNING_KEY>` as a third trusted signing authority.)*

**Step 2 — Initialize Tailnet Lock (Wrap-Proof Two-Step Preview, Then Separate Confirm):**
Using short shell variables prevents terminal copy-paste line-wrapping from dropping the second signing key.

First, run the **dry-run preview** (without `--confirm`, Tailscale prints the proposed signing keys and exits without activating Tailnet Lock):
```bash
K1="<WORKSTATION_SIGNING_KEY>"
K2="<SERVER_SIGNING_KEY>"
tailscale lock init --gen-disablements 3 "$K1" "$K2"
```

Confirm the preview prints **both** signing keys. Only then run the **activation command** (have your encrypted password manager open and ready to save all 3 printed disablement secrets):
```bash
tailscale lock init --confirm --gen-disablements 3 "$K1" "$K2"
```
**Immediately upon completion:**
1. Copy the three printed **disablement secrets** (`<DISABLEMENT_SECRET_1..3>`) into your **encrypted password manager** (e.g., Apple Passwords / KeePassXC / 1Password) and/or a **physical fireproof safe** (never in plaintext cloud notes, chat logs, or Git).
2. Wipe your clipboard and erase terminal scrollback (`Cmd + K` in Apple Terminal):
```bash
pbcopy < /dev/null && printf '\e[3J\e[H\e[2J'
```
3. Confirm that **both** Workstation and Linux Server appear as trusted signing keys:
```bash
tailscale lock status
ssh linux-tailnet tailscale lock status
```

**Step 3 — Sign Any Offline / Future Tailnet Devices:**
Existing online nodes are signed automatically on init. If a currently offline device wakes up later (or you add a new phone/laptop) and appears unsigned in `tailscale lock status`, verify its `<NODE_KEY>` out-of-band on the device (`tailscale status --self`) and approve it once:
```bash
tailscale lock sign <NODE_KEY>
```
**Expected output:** `Tailnet lock is ENABLED`, both signing nodes listed as trusted signing keys, and zero unauthorized peers.

**Emergency Recovery Procedure (Documented Offline):**
If both signing devices are permanently destroyed simultaneously, disable Tailnet Lock from any remaining node without saving the secret in shell history:
```bash
(
  read -r -s -p "Disablement secret: " SECRET && echo
  tailscale lock disable "$SECRET"
)
```

---

## Priority 1 — This Week (Client-Side PQ Encryption, Encrypted DNS & Linux Server Isolation)

### P1.1 — Install Modern `age` (`v1.4+` Native ML-KEM-768) and `restic` for Zero-Plaintext Cloud Storage

**Why:** Cloud providers managing server-side encryption keys remain vulnerable to account compromise, provider breaches, and compelled access. Encrypting sensitive archives client-side with post-quantum hybrid **ML-KEM-768 + X25519 (`age` v1.4+)** and **restic** ensures only opaque ciphertext ever touches external buckets—protecting your data under both cryptographic physics and user-held encryption boundaries (Bill C-22 s. 2(4)).

**Step 1 — Install `age` and `restic` via Homebrew on macOS (or verified Linux package):**
```bash
brew update && brew install age restic
age --version
restic version
```
Inspect `age-keygen --help`: on **`age v1.4.0+`**, `age-keygen` generates a **native post-quantum hybrid `ML-KEM-768 + X25519` key pair BY DEFAULT** (earlier `age 1.3.x` builds use `-pq`).

**Step 2 — Generate an Offline-Protected Post-Quantum Identity (`age1pq1...`):**
```bash
mkdir -p ~/.config/age && chmod 700 ~/.config/age
# On age v1.4+: post-quantum ML-KEM-768 + X25519 is default (use `age-keygen -pq` on age 1.3.x)
age-keygen -o ~/.config/age/pq-identity.txt
chmod 600 ~/.config/age/pq-identity.txt
```
Inspect ONLY the public recipient string (confirm it starts with `age1pq1...`):
```bash
age-keygen -y ~/.config/age/pq-identity.txt
```
> **Custody & Backup Hygiene:** Immediately copy `~/.config/age/pq-identity.txt` into your encrypted password manager and/or an offline encrypted backup USB in a secure physical location. **Never** commit `pq-identity.txt`, its contents, or `.age` encrypted blobs into a Git repository.

**Step 3 — Pin Your Post-Quantum Recipient (`age1pq1...`) in `~/.zshrc`:**
```bash
export AGE_PQ_RECIPIENT="<YOUR_AGE1PQ1_PUBLIC_RECIPIENT>"
```
Verify before encrypting that `$AGE_PQ_RECIPIENT` starts strictly with `age1pq1` (not a legacy classical `age1...` recipient).

**Step 4 — Verify Client-Side Encrypt/Decrypt Round-Trip & Full Restore Before Cloud Upload:**
```bash
(
  set -euo pipefail
  # Verify recipient prefix is post-quantum hybrid (age1pq1...)
  [[ "$AGE_PQ_RECIPIENT" == age1pq1* ]] || { echo "ERROR: Non-PQ age recipient!" >&2; exit 1; }

  mkdir -p ~/staging ~/.cache/restore-verify && chmod 700 ~/.cache/restore-verify
  # Encrypt a local staging tar archive strictly with PQ hybrid ML-KEM-768
  tar -C ~/path/to -cf - sensitive-folder | age -r "$AGE_PQ_RECIPIENT" -o ~/staging/sensitive-folder.tar.age

  # Practice a full restore inside a private 0700 directory on your encrypted disk and verify byte-level parity
  VERIFY_DIR="$(mktemp -d "$HOME/.cache/restore-verify/age-check-XXXXXX")"
  chmod 700 "$VERIFY_DIR"
  age -d -i ~/.config/age/pq-identity.txt ~/staging/sensitive-folder.tar.age | tar -xf - -C "$VERIFY_DIR"
  diff -ru ~/path/to/sensitive-folder "$VERIFY_DIR/sensitive-folder"
  echo "Verified restore parity in $VERIFY_DIR (securely remove $VERIFY_DIR after inspection)."
)
```

**Step 5 — Initialize Deduplicated Zero-Knowledge `restic` Backups & Restore Acceptance Check:**
```bash
# Store a high-entropy passphrase in your offline password manager (never in shell history or Git)
export RESTIC_REPOSITORY="<BACKUP_BUCKET_URI>"
restic init

# Run incremental encrypted backup (client-side AES-256-CTR + Poly1305 authenticated chunks)
restic backup ~/Documents/sensitive-work --exclude-caches

# Verify repository integrity AND run an actual file-restore acceptance drill into a private 0700 directory
restic check --read-data-subset=5%
restic snapshots
mkdir -p ~/.cache/restore-verify && chmod 700 ~/.cache/restore-verify
RESTIC_VERIFY_DIR="$(mktemp -d "$HOME/.cache/restore-verify/restic-check-XXXXXX")"
chmod 700 "$RESTIC_VERIFY_DIR"
restic restore latest --target "$RESTIC_VERIFY_DIR"
# Remove $RESTIC_VERIFY_DIR once you have confirmed restored files match expectations.
```
*(For long-horizon HNDL defense on static cold archives synced to third-party cloud storage, wrap periodic archive snapshots in `age -r "$AGE_PQ_RECIPIENT"` so archival blobs carry NIST `FIPS 203 ML-KEM-768` protection end-to-end.)*

---

### P1.2 — Enforce Encrypted DNS (Quad9 DoH / Tailscale Override) + Blinding ISP Metadata

**Why:** Unencrypted UDP/53 DNS leaks every domain you visit to local Wi-Fi routers and ISPs, building a rich behavioral metadata profile even when HTTPS hides page contents. Pairing Encrypted DNS with TLS 1.3 hybrid post-quantum key exchange (`X25519MLKEM768`), **Encrypted Client Hello (ECH)**, and optional multi-hop PQ VPN traffic padding eliminates plaintext DNS, cleartext TLS SNI, and ISP destination-IP correlation.

> **November 2026 Public DNS Update:** Mullvad permanently retired its standalone public encrypted DNS (`dns.mullvad.net`) on November 2, 2026 and shifted sponsorship to the **Quad9 Foundation** (Swiss non-profit, zero-PII logging; Mullvad's *internal* DNS inside the paid Mullvad VPN app remains active).

**Step 1A — If Using Tailscale Across Multiple Devices (Recommended — Zero `.mobileconfig` Conflicts):**
1. Open **Tailscale Admin Console -> DNS** (`https://login.tailscale.com/admin/dns`).
2. Under **Global nameservers**, click **Add nameserver -> Quad9** (Tailscale automatically upgrades Quad9 to encrypted **DNS-over-HTTPS** under the hood).
3. Toggle **Override DNS servers -> ON**.
   *(Do **not** stack a separate macOS `.mobileconfig` DNS profile on top of Tailscale Override DNS—running both simultaneously causes macOS resolver conflicts.)*

**Step 1B — Standalone macOS Without Tailscale Override DNS:**
- Install the official **Quad9** (`https://quad9.net`) or **NextDNS** (logging disabled) encrypted DNS `.mobileconfig` profile via **System Settings -> General -> Device Management (Profiles)** (note: some macOS 26.1+ builds require updated profiles; test with `scutil --dns` after installing).

**Step 2 — Verify Active macOS Resolvers & Browser PQ TLS 1.3 (`X25519MLKEM768`) + ECH:**
```bash
scutil --dns | head -n 45
```
Confirm active resolvers no longer fall back to an untrusted plaintext LAN gateway (`<LAN_GATEWAY_IP>`).
- **Chromium / Brave / Edge / Chrome:** Confirm TLS 1.3 PQ key exchange (`X25519MLKEM768`) and Encrypted Client Hello (ECH) are enabled in browser security settings.
- **Firefox:** Confirm ML-KEM hybrid TLS 1.3 and `network.dns.echconfig.enabled = true`, plus **Max Protection** DoH (and Oblivious HTTP / RFC 9458 relay where supported).
- **Live Self-Check:** Visit `https://pq.cloudflareresearch.com` or inspect DevTools **Security** tab on a Cloudflare-hosted site to confirm negotiated key exchange shows **`X25519MLKEM768`** and ECH is active.

**Step 3 — Optional Middleman-Starvation Layer (Hide Destination IPs, Cloud Backups & Traffic Timing):**
- **Multi-Hop PQ VPN + Traffic Padding:** Even with DoH, an ISP still observes destination IP addresses and packet timing bursts. A no-logs multi-hop VPN supporting **Post-Quantum WireGuard** and **traffic padding / cover traffic** (such as Mullvad VPN with Quantum-Resistant Tunnels + DAITA + Multihop, or Proton VPN) splits IP/destination knowledge across independent hops and flattens timing/size side-channels.
- **Apple Cloud E2EE:** On Apple devices, enable **Advanced Data Protection (ADP)** for iCloud (`System Settings -> Apple Account -> iCloud -> Advanced Data Protection`) and **iCloud Private Relay** (RFC 9458 / OHTTP-style dual-hop Safari relay) so neither Apple nor your ISP holds both identity and payload/browsing history.

---

### P1.3 — Harden Linux Server (Ubuntu 24.04 LTS)

**Why:** Common Linux server baseline gaps include: (1) `sshd` reachable on non-tailnet LAN interfaces rather than exclusively over Tailscale; (2) Ubuntu 24.04 stock OpenSSH (`9.6p1`) supporting `sntrup761x25519-sha512@openssh.com` without pinning PQ-only KEX (and predating OpenSSH `10.x` `mlkem768x25519-sha256`); and (3) an unencrypted `ext4` root filesystem exposing data-at-rest if hardware is lost, serviced, or seized.

> **MANDATORY PRE-CHANGE LOCKOUT-PREVENTION & ROLLBACK PROTOCOL:**
> 1. Confirm you have **physical console / local keyboard access** (or verified out-of-band console) before changing firewall or SSH rules.
> 2. Connect **over `<SERVER_TAILSCALE_IP>` (`tailscale0`) FIRST** and keep this primary SSH session open until a **fresh second terminal** successfully authenticates and passes verification.
> 3. **Stop condition:** If `sudo sshd -t` fails, if `sudo sshd -T` does not show the expected effective KEX/auth values, or if a fresh second terminal cannot log in, **immediately roll back** (`sudo rm -f /etc/ssh/sshd_config.d/00-pq-hardening.conf && sudo systemctl reload ssh` and/or `sudo ufw disable`) from the still-open primary session!

#### Step 1 — Restrict Inbound Traffic via `ufw` to `tailscale0` Only (Fail-Closed Lockout-Prevention Subshell)

```bash
# Inspect current rules first (read-only)
ip -br addr show tailscale0
sudo ufw status verbose

# Fail-closed subshell: ABORTS automatically unless your current SSH session arrives on tailscale0!
(
  set -euo pipefail
  TS_IP="$(tailscale ip -4)"
  read -r _ _ SSH_LOCAL_IP SSH_LOCAL_PORT <<< "${SSH_CONNECTION:-}"
  if [[ -z "$TS_IP" || "$SSH_LOCAL_IP" != "$TS_IP" ]]; then
    echo "ERROR: Current SSH session is NOT arriving over tailscale0 (${TS_IP:-unknown}). Reconnect over Tailscale first!" >&2
    exit 1
  fi
  if [[ ! "$SSH_LOCAL_PORT" =~ ^[0-9]+$ || "$SSH_LOCAL_PORT" -lt 1 || "$SSH_LOCAL_PORT" -gt 65535 ]]; then
    echo "ERROR: Unable to parse active SSH server port from SSH_CONNECTION." >&2
    exit 1
  fi

  # Add the active tailscale0 SSH allow rule BEFORE setting default deny incoming (avoids transient denial if ufw is already active)
  sudo ufw allow in on tailscale0 to any port "$SSH_LOCAL_PORT" proto tcp comment 'SSH via Tailscale only'

  # Option B (only if hosting additional Tailnet-Lock-signed services on tailscale0):
  # sudo ufw allow in on tailscale0 to any port <SERVICE_PORT> proto tcp comment 'Internal tailnet service'

  # Optional: outbound WireGuard UDP hole-punching and DERP already work via default allow outgoing;
  # uncomment ONLY if you specifically require inbound direct WireGuard UDP on a known LAN interface:
  # sudo ufw allow in on <LAN_IFACE> to any port 41641 proto udp comment 'Tailscale WireGuard direct peer-to-peer'

  sudo ufw default deny incoming
  sudo ufw default allow outgoing

  # Interactive confirmation prompt (no --force)
  sudo ufw enable
  sudo ufw status verbose
)
```
*(Verify you can open a **second** SSH session over `<SERVER_TAILSCALE_IP>` right now before touching `sshd_config.d`. Rollback from your still-open primary session if needed: `sudo ufw disable`.)*

#### Step 2 — Enforce Post-Quantum SSH KEX & Disable Password Auth (`00-` First-Match-Wins Drop-In)

> **CRITICAL UBUNTU 24.04 BOOT-LOCKOUT WARNING:** Do **NOT** set `ListenAddress <SERVER_TAILSCALE_IP>` in `sshd_config.d` unless you explicitly configure systemd ordering against `tailscaled.service` and test a full reboot with physical console access. On Ubuntu 24.04 (including `ssh.socket` socket activation), SSH starts before `tailscale0` assigns its IP at boot, which causes `sshd` to fail binding and lock you out after reboot! Enforcing `ufw allow in on tailscale0` with `default deny incoming` provides strict `tailscale0`-only isolation without boot-ordering lockout risk.

First inspect existing drop-ins and supported server KEX algorithms:
```bash
ssh -V
ls -la /etc/ssh/sshd_config.d/
sudo sshd -T | grep -E '^(kexalgorithms|passwordauthentication|kbdinteractiveauthentication|permitrootlogin)'
ssh -Q kex | grep -E 'mlkem|sntrup'
```

Because OpenSSH applies a **first-match-wins** rule across drop-ins sorted lexicographically (so `50-cloud-init.conf` would override `99-*.conf`!), create **`00-pq-hardening.conf`** inside a fail-closed guard that refuses to silently overwrite an existing file:
```bash
(
  set -euo pipefail
  DROPIN="/etc/ssh/sshd_config.d/00-pq-hardening.conf"
  if [[ -e "$DROPIN" ]]; then
    echo "ERROR: $DROPIN already exists; back it up and review before modifying." >&2
    exit 1
  fi
  sudo tee "$DROPIN" >/dev/null <<'EOF'
# December 2026 Ubuntu 24.04 SSH Hardening (00- prefix wins first-match evaluation)
# Enforce hybrid post-quantum KEX on Ubuntu 24.04 OpenSSH 9.6p1
# NOTE: Once upgraded to OpenSSH 10.x, prepend mlkem768x25519-sha256,sntrup761x25519-sha512,
KexAlgorithms sntrup761x25519-sha512@openssh.com

Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com

PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowAgentForwarding no
X11Forwarding no
EOF
)
```

**Test syntax AND assert exact effective `sshd -T` values BEFORE reloading (fail-closed subshell ensures a failed `sshd -T` NEVER reloads!):**
```bash
(
  set -euo pipefail
  sudo sshd -t
  CFG="$(sudo sshd -T)"
  grep -q '^kexalgorithms sntrup761x25519-sha512@openssh\.com$' <<< "$CFG"
  grep -q '^passwordauthentication no$' <<< "$CFG"
  grep -q '^permitrootlogin no$' <<< "$CFG"
  (sudo systemctl reload ssh || sudo systemctl restart ssh.socket)
)
```
*(Note: On Ubuntu 24.04 with systemd socket activation, `systemctl reload ssh` can report `ssh.service is not active` if no persistent daemon is running; `ssh.socket` spawns fresh `sshd` instances with the new config automatically.)*

Verify effective policy AND test authenticated PQ login from a **fresh second terminal** before closing your primary session (`set -o pipefail` rejects exit 255 auth failures AND `grep -E` rejects classical-only KEX):
```bash
# From your workstation (second terminal) — fails closed if authentication fails OR classical KEX is negotiated:
(
  set -euo pipefail
  ssh -vvv -o BatchMode=yes linux-tailnet true 2>&1 | grep -iE 'kex: algorithm: (mlkem|sntrup)'
)
```
**Expected output:** exit status `0` and `debug1: kex: algorithm: sntrup761x25519-sha512@openssh.com`, while `ufw status verbose` allows only your explicitly permitted `tailscale0` port(s) and denies all other inbound interfaces.

**OpenSSH `10.x` Upgrade Tracking Note (Ubuntu 24.04):**
Ubuntu 24.04 currently ships OpenSSH `9.6p1`, which supports hybrid `sntrup761x25519-sha512@openssh.com` (NTRU Prime + X25519—post-quantum secure, though pre-FIPS 203). Track Ubuntu LTS security backports or the next LTS upgrade (`26.04`) to transition cleanly onto OpenSSH `10.x` and standardized NIST `FIPS 203` **`mlkem768x25519-sha256`**. When upgraded, update `KexAlgorithms` in `/etc/ssh/sshd_config.d/00-pq-hardening.conf` to:
`KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com` and re-verify with `sudo sshd -t && sudo sshd -T | grep -i '^kexalgorithms'`.

#### Step 3 — Protect Sensitive Data on an Unencrypted `ext4` Root (`LUKS2` Container Vault + `age -pq`)

Because re-imaging a server's root NVMe for full-disk encryption is disruptive, isolate sensitive working files, datasets, and credentials inside an on-demand **LUKS2 encrypted container vault** plus **`age -pq`** cold archives.

**Part A — First-Time Provisioning ONLY (Fail-Closed Subshell Guard Against Overwriting Existing Vaults):**
```bash
# 1. Install cryptsetup and check free disk space FIRST
# (Note: Ubuntu 24.04 apt ships an older `age` build without ML-KEM-768 PQ support; install upstream `age >= 1.4.0`
#  from https://github.com/FiloSottile/age/releases and verify `age-keygen --help` before Part B!)
sudo apt-get update && sudo apt-get install -y cryptsetup
df -h "$HOME"

# 2. Guarded creation inside a fail-closed subshell (aborts immediately on any error; never closes your SSH shell!)
(
  set -euo pipefail
  mkdir -p "$HOME/.vaults" "$HOME/vault" && chmod 700 "$HOME/.vaults" "$HOME/vault"
  VAULT_IMG="$HOME/.vaults/sovereign-vault.luks"
  if [[ -e "$VAULT_IMG" ]]; then
    echo "ERROR: Refusing to overwrite existing vault container: $VAULT_IMG" >&2
    exit 1
  fi
  if [[ -e /dev/mapper/sovereign-vault ]]; then
    echo "ERROR: Mapper /dev/mapper/sovereign-vault already exists; refusing to format." >&2
    exit 1
  fi

  # Pre-allocate real blocks (e.g., 16G; adjust to your verified free disk budget) so root cannot unexpectedly fill
  fallocate -l 16G "$VAULT_IMG"
  chmod 600 "$VAULT_IMG"

  # Format with hardened LUKS2 (AES-256-XTS + Argon2id KDF); supply a high-entropy passphrase stored offline
  sudo cryptsetup luksFormat \
    --type luks2 \
    --cipher aes-xts-plain64 \
    --key-size 512 \
    --hash sha512 \
    --pbkdf argon2id \
    "$VAULT_IMG"

  # Open once and create inner ext4 filesystem (FIRST TIME ONLY)
  sudo cryptsetup open "$VAULT_IMG" sovereign-vault
  sudo mkfs.ext4 -m 0 /dev/mapper/sovereign-vault
  sudo mount /dev/mapper/sovereign-vault "$HOME/vault"
  sudo chown "$USER:$USER" "$HOME/vault"
  chmod 700 "$HOME/vault"
)
```

**Part B — Routine Daily Mount / Unmount (Non-Destructive):**
```bash
# Unlock & mount existing vault
sudo cryptsetup open "$HOME/.vaults/sovereign-vault.luks" sovereign-vault && \
  sudo mount /dev/mapper/sovereign-vault "$HOME/vault"

# Lock immediately when finished with sensitive work (zeroes kernel DM-Crypt keys in RAM)
sudo umount "$HOME/vault" && sudo cryptsetup close sovereign-vault

# Check whether unencrypted swap could leak RAM pages to disk
swapon --show
```
*(If unencrypted disk swap is present, disable it or migrate to encrypted swap/zram so decrypted vault buffers are never flushed to plaintext blocks on root `ext4`.)*

For static exports leaving the LUKS2 vault, encrypt directly to your verified `age1pq1...` PQ recipient:
```bash
(
  set -euo pipefail
  [[ "$AGE_PQ_RECIPIENT" == age1pq1* ]] || { echo "ERROR: Non-PQ age recipient!" >&2; exit 1; }
  tar -C "$HOME/vault" -cf - export-dir | age -r "$AGE_PQ_RECIPIENT" -o "$HOME/export-dir.tar.age"
)
```

---

## Priority 2 — Comms, Hardware MFA & Continuous Drift Detection

### P2.1 — Deploy a Matched Pair of FIDO2 Hardware Security Keys (`ed25519-sk` + WebAuthn)

**Why:** Software SSH keys and SMS/TOTP MFA can be exfiltrated or phished. Hardware-bound FIDO2 keys ensure private key material never leaves the secure element and requires physical touch + PIN (`verify-required`) on every authentication.

1. **Procure two independent FIDO2 keys** (e.g., YubiKey 5 Series / Nitrokey 3):
   - **Primary Key:** daily carry.
   - **Backup Key:** stored offline in a secure physical location (register **both** keys on every account immediately so losing one never causes lockout).
2. **Generate hardware-resident SSH keys on macOS (use Homebrew `openssh` if macOS `/usr/bin/ssh-keygen` lacks FIDO2 `ed25519-sk` support):**
```bash
# Install Homebrew openssh if `ssh-keygen -t ed25519-sk` is unsupported by Apple's built-in binary:
# brew install openssh && SSH_KEYGEN="$(brew --prefix)/bin/ssh-keygen"
SSH_KEYGEN="ssh-keygen"

# Primary hardware key
"$SSH_KEYGEN" -t ed25519-sk -O resident -O verify-required \
  -C "operator-fido2-primary-2026" -f ~/.ssh/id_ed25519_sk_primary

# Swap to Backup hardware key and repeat
"$SSH_KEYGEN" -t ed25519-sk -O resident -O verify-required \
  -C "operator-fido2-backup-2026" -f ~/.ssh/id_ed25519_sk_backup
```
3. **Add both `.pub` keys** to your Linux server's `~/.ssh/authorized_keys` and GitHub SSH authentication + commit-signing settings, then retire legacy unencrypted software SSH keys.
4. **Enforce WebAuthn / Passkey MFA** on:
   - GitHub (disable SMS fallback)
   - Primary email provider
   - Tailscale identity provider (IdP)
   - Password manager
   - Domain registrar & cloud console accounts

---

### P2.2 — Post-Quantum End-to-End Messaging (`Signal`) & Mobile Hardening

**Why:** Per CISA/FBI December 2024 guidance following Salt Typhoon, assume carrier SMS and standard cellular voice are exposed. **Signal** deploys both **PQXDH** (post-quantum initial key agreement) and **SPQR — Sparse Post-Quantum Ratchet** (continuous post-quantum forward secrecy and post-compromise security, formally verified in Rust `libsignal`).

Configure the following invariants on Signal (mobile + linked desktop):
- **Registration Lock:** ON with a high-entropy PIN stored in your password manager (prevents SIM-swap hijacking).
- **Sealed Sender:** ON (minimizes server-visible sender metadata).
- **Default Disappearing Messages:** Set a short default timer (e.g., 1 day or 1 week) for new conversations.
- **Safety Numbers:** Verify out-of-band in person or over voice for high-trust contacts.
- **Screen Security & Link Previews:** Enable Screen Security; disable link previews if sharing sensitive internal URLs.
- **Mobile OS Posture:** Keep primary mobile device unrooted/un-jailbroken, fully patched, with **Apple Lockdown Mode** (iOS) or **Google Advanced Protection** (Android) enabled.

---

### P2.3 — Optional Sovereign PQ Overlay: WireGuard + Rosenpass

**Why:** While Tailscale with **Tailnet Lock** provides strong day-to-day operational ergonomics and blocks control-plane key injection, workloads requiring a zero-third-party-control-plane post-quantum tunnel can layer **WireGuard + Rosenpass**.

- **Architecture:** **Rosenpass** performs an out-of-band post-quantum key exchange (`ML-KEM` / Classic McEliece hybrid) every ~2 minutes and injects fresh high-entropy symmetric keys directly into WireGuard's native `PresharedKey` slot—upgrading WireGuard to continuous post-quantum forward secrecy without modifying WireGuard's minimal kernel codebase.
- **Deployment Pattern:** Run a direct point-to-point WireGuard + Rosenpass tunnel between your workstation and Linux server (or a dedicated sovereign gateway) with static peer public keys exchanged strictly out-of-band, keeping WireGuard UDP ports restricted to authorized endpoints.

---

### P2.4 — Continuous Drift Detection & Local Canary Visibility

**Why:** As demonstrated by frozen gate `S2_GATEWAY_FAILURE_PROOF` in this repository, **silent software and configuration drift** after OS updates, Homebrew upgrades, or VPN reconfigurations is the primary reason initially hardened hosts silently revert to classical crypto or open firewall ports.

**Step 1 — Run the Read-Only Posture Auditor Weekly and After Every macOS/Ubuntu Update:**
```bash
cd "<PATH_TO_CLONED_REPO>"

# Read-only host posture check (zero host mutations; emits machine-readable GO/NO_GO receipt)
python3 -I bin/sovereign-lab.py audit-local --pretty

# Verify all 7 frozen gates S1-S7 and mechanical coherence
python3 -I bin/sovereign-lab.py verify-all --pretty
python3 pipeline/check_coherence.py
```

**Step 2 — Optional Local-LAN Deception / Tripwire Visibility:**
- Deploy strictly **local, non-intrusive** tripwires solely on your own private LAN (for example, an isolated **OpenCanary** honeypot listener on an unused LAN port or offline-placed decoy **Canarytokens** inside local staging directories) to receive immediate alerts if an unauthorized device scans your local subnet. Never deploy active countermeasures or external probes outside your own hardware.

---

## Verification & Recurring Maintenance Checklist

| Cadence | Check Command / Action | Pass Criterion (`GO`) |
| :--- | :--- | :--- |
| **Immediate (Post-P0)** | `( set -euo pipefail; ssh -vvv -o BatchMode=yes linux-tailnet true 2>&1 \| grep -iE 'kex: algorithm: (mlkem\|sntrup)' )` | Exits `0` and shows `mlkem768x25519-sha256` or `sntrup761x25519-sha512@openssh.com` (never `ecdh-sha2-nistp256` or auth failure) |
| **Immediate (Post-P0)** | `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate --getstealthmode` | Both Firewall (`State = 1`) and Stealth Mode enabled |
| **Immediate (Post-P0)** | `sudo lsof -nP -iTCP:5000,7000 -sTCP:LISTEN` | Zero wildcard listeners |
| **Immediate (Post-P0)** | `tailscale lock status` | `ENABLED`; dual signing keys verified; offline disablement secrets stored safely |
| **Weekly / Post-OS-Update** | `python3 -I bin/sovereign-lab.py audit-local --pretty` | `verdict == "GO"` on all enabled posture checks; zero unexpected drift |
| **Monthly** | `restic check` + sample restore of an `age` ML-KEM-768 encrypted archive | Clean integrity pass and verified offline decryption |
| **Quarterly** | Check Linux server OpenSSH package version (`ssh -V`) & FIDO2 backup key test | Upgrade server to OpenSSH `10.x` (`mlkem768x25519-sha256`) as soon as officially packaged; confirm backup hardware key unlocks accounts |
