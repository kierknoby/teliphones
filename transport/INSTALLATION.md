# TELIPHONES Rendezvous installation and operation

These commands install the optional, provider-independent reference service from a checked-out TELIPHONES repository on **Debian 12, Debian 13 or Ubuntu 24.04 LTS**. It is self-hostable and does not require a hosted rendezvous provider. This implementation has not yet been accepted on a live host; use a disposable VM first. Client adapters are not implemented.

## Requirements and network policy

Supported installer targets are Debian 12, Debian 13 and Ubuntu 24.04 LTS with systemd; x86_64/amd64 and aarch64/arm64; Python 3.11 or newer on Debian and Python 3.12 or newer on Ubuntu 24.04. The CI workflow is configured to run regression tests and install the hash-pinned dependency graph in Debian 12/Python 3.11, Debian 13/Python 3.13 and Ubuntu 24.04/Python 3.12 x86_64 containers. The Ubuntu job has not been verified by a successful run. Workflow configuration does not establish ARM wheel availability or a live installation. Suggested starting host: 1 vCPU, 1 GiB RAM, 10 GiB free storage; one public IPv4/IPv6 address and a DNS name resolving only to public addresses. These estimates are not capacity guarantees. The installer checks supported OS/version, CPU architecture, Python version, memory, disk, DNS and occupied ports. It does not change firewall rules or disable services.

Plan inbound **TCP 443** (TLS WebSocket) and **UDP 51822** (endpoint observation) at the rendezvous server. Let's Encrypt standalone issuance and renewal also require temporary inbound **TCP 80** at certificate renewal time. The PBX does not need new public listener ports for relay-only design intent. Apply network/cloud/host firewall rules separately after confirming organization policy. The installer requires explicit acknowledgement that these paths are provided and makes no firewall edits. Use the installer's `--tcp-port` and `--udp-port` arguments for different approved ports; defaults are 443 and 51822.

## Install

From the trusted cloned TELIPHONES checkout on the target server, as root (or invoke with `sudo`):

```sh
sudo python3 transport/install.py
```

Optional listener arguments can be supplied before the interactive prompts,
for example `--tcp-port 443 --udp-port 51822`; supplied values are re-confirmed
in the prompt. Installer invocation switches are currently only `--source`,
`--tcp-port` and `--udp-port`.

The interactive installer requests a public hostname and ports, validates public DNS, checks listener conflicts and host resources, and offers either a local trusted certificate/key import or Certbot standalone issuance. First-time Let's Encrypt setup requests an expiry/security contact email; HTTP-01 standalone issuance requires TCP 80 reachable and unoccupied. Certbot state is placed under `/etc/letsencrypt` and the deploy hook is installed under its renewal hooks. On both Debian and Ubuntu the installer uses apt package names `python3`, `python3-venv`, `python3-pip`, `systemd`, `iproute2`, `passwd`, `libc-bin` and `apt`; `certbot` is required only for initial Let's Encrypt setup. It creates a dedicated system group/user with `groupadd`/`useradd`, prepares a private venv from `transport/requirements.lock` with pip hash checking, validates certificate dates, key match and DNS SAN, writes protected config and unit files, enables the hardened service and displays enrolment instructions. The same systemd unit, service account, root-owned config and TLS permissions, and `/etc/letsencrypt` deploy-hook paths are used on all supported platforms; they are covered by tests, but not live-system acceptance. Releases are staged under a private temporary name and only published after dependency setup; the current active release is reused on rerun, including after an upgrade. Interrupted staging directories are recovered only after ownership/type checks. Config, credentials and identities are preserved on rerun; existing listener endpoints are preserved unless a mismatch is explicitly confirmed. The installer does not silently rotate or overwrite an existing TLS identity. If activation or the post-install health check fails, it attempts to restore prior state. Host-level fault-injection and recovery acceptance remain outstanding.

The `transport/requirements.in` inputs pin direct package versions; `transport/requirements.lock` pins the complete dependency graph and approved artifacts with SHA-256 hashes. This includes `typing-extensions==4.15.0`, required by aiohttp on Python versions below 3.13. Install using `python3 -m pip install --require-hashes -r transport/requirements.lock`; installer and CI use this mode. `pyproject.toml` declares Python `>=3.11`; Ubuntu 24.04's supported interpreter baseline is Python 3.12. Pip hash checking fails closed if no compatible wheel or approved source artifact exists. CI starts from a clean virtual environment, installs only from the lock, and covers the three x86_64 OS/Python combinations. Native Debian/Ubuntu and aarch64 installation acceptance remain outstanding. Never install from an untrusted repository snapshot.

Service configuration is stored root-owned, mode `0640`, readable by the
dedicated service group and not writable by the daemon. TLS files use root
ownership, service-group read access and mode `0640`; the credential ledger is
root-only beneath `/var/lib/teliphones-rendezvous` with directory mode `0700`
and file mode `0600`. The CLI shim and systemd unit are root-managed. Treat
backup archives as secrets because they contain the private TLS key and the
one-time enrolment ledger.

Let's Encrypt uses `certbot certonly --standalone` and installs the deploy hook in `transport/post_renew.py`. Renewals stage and validate the new cert/key pair before service reload. The hook is not yet accepted on a live Certbot host; inspect the installed hook and test renewal rollback on a disposable VM:

```sh
sudo less /etc/letsencrypt/renewal-hooks/deploy/teliphones-rendezvous
```

The hook preserves the existing files if staging/validation fails. It validates with the daemon's canonical config/TLS loader and requires an HTTPS health response reporting the exact configuration generation after reload. Monitor the Certbot timer and service journal. An imported certificate has no renewal automation; arrange renewal with its issuing authority and use the same checked staging procedure.

## Administration command reference

All commands use `sudo teliphones-rendezvous ...`; mutating operations require root. `status` and `version` are informational; `health` performs an HTTPS request and requires working DNS/certificate trust.

| Command | Exact behaviour |
|---|---|
| `status` | Show installed/not-installed, systemd active state and non-secret host/port values; exit 3 if absent. |
| `health` | GET `https://<configured-host>:<tcp-port>/healthz` with normal TLS validation; report only healthy/unhealthy protocol status. |
| `version` | Print tool version and rendezvous wire protocol. |
| `enrol issue PBX_ID ED25519_PUBLIC_KEY [--ttl SECONDS] [--authorize-reenrolment]` | Root-only. Create a 32-byte random URL-safe token, purpose/identity/public-key-bound, default 600-second lifetime (60–3600 allowed); persist only the SHA-256 token digest in mode-0600 state. Print the token once. A PBX with revocation history requires the flag and typing `REENROL PBX_ID`; the old key remains denied. Only after valid proof for the explicitly authorized new key does the ledger clear the superseded key's revocation entry. This is explicit local administrator authorization, not identity proof. |
| `enrol complete PBX_ID ED25519_PUBLIC_KEY [--proof-file MODE_0600_FILE]` | Root-only. Read the one-time token using a hidden prompt and the proof from an interactive prompt or protected mode-0600 file; neither secret is a process argument. Verify exact identity/key binding and Ed25519 proof signature over `TELIPHONES-RENDEZVOUS-ENROLMENT/1 NUL PBX_ID NUL TOKEN`; consume durably before config update; if activation fails, restore config and return the still-live token to unused state. It is not a bearer-token enrolment endpoint. |
| `list` | Show enrolled PBX IDs and public keys only. Never shows private credentials. |
| `revoke PBX_ID` | Root-only. Persist the PBX/key revocation in the credential ledger, invalidate pending credentials for that key, remove the configured key and confirm daemon generation activation; a failed activation restores the prior config and ledger. Restores merge revocations monotonically. A revoked key cannot be re-authorized; rotate to a new key and use the explicit re-enrolment procedure. |
| `diagnostics` | Show version, redacted config and selected systemd state. TLS paths, enrolled key values, host identity and credentials are omitted. |
| `reload` | Root-only. Validate current config/TLS files, send systemd reload (SIGHUP), then poll HTTPS health until the active daemon reports the exact new config/certificate generation. Signal delivery alone is not success. |
| `upgrade ARCHIVE --sha256 HEX` | Root-only. Accept only a local archive whose SHA-256 matches the explicitly supplied digest; this detects transfer errors only if the expected digest was obtained independently and is not a publisher signature. Reject unsafe paths/links/devices, extract a bounded `transport/` tree, parse and cross-check version/Python metadata, require the hash lock, create an isolated venv, validate existing config, create a protected backup, switch versioned source symlink, restart and health-check. On failure it restores the prior source and confirms recovery health. A failed inactive release is retained for forensic safety and blocks future uninstall inventory checks until reconciled by an administrator; do not delete it blindly. |
| `backup` | Root-only. Atomically create mode-0600 archive containing config, enrolment credential ledger and TLS identity. Copy the backup to encrypted, access-controlled offline storage; the server copy is not disaster recovery. |
| `restore ARCHIVE --sha256 HEX` | Root-only. Require matching digest, validate archive members, back up current state, and validate staged config/key/cert through the daemon's canonical loader. Credential consumption and revocation history are merged monotonically, so a backup cannot unconsume a token or reactivate a currently revoked key. Restore is rolled back, including ownership/modes, unless the restarted daemon confirms the restored generation over HTTPS. |
| `reconcile-releases` | Root-only recovery helper. Rebuild the protected inventory from every root-owned regular file in the managed release tree, after verifying the active pointer. It does not delete releases; inspect inactive releases and retain the pre-operation backup before retrying uninstall. |
| `uninstall [--dry-run] [--purge-data --confirm PERMANENTLY-REMOVE-TELIPHONES-RENDEZVOUS-DATA]` | Root-only. Requires a root-owned ownership manifest. Validates every release-tree item as root-owned, regular, non-symlink and on the same filesystem; refuses on uncertain ownership. `--dry-run` prints the validated targets without action. Default preserves persistent config, identities, credential ledger and backups. Purging requires the exact flag, exact phrase and typing the configured hostname; unrelated files block removal. |

### Enrolment proof generation

The PBX administrator generates a random Ed25519 signing identity in a protected PBX or trusted offline environment and retains its private key there. The proposed public key must use unpadded base64url encoding of the raw 32-byte public key. After receiving the one-time token out of band, the PBX signer signs the exact bytes shown below; the signature is unpadded base64url of 64 bytes. Never put private keys or tokens in command-line history, shell variables, support bundles or logs. `enrol complete` prompts for token and proof without echo; a proof may instead be read from a mode-0600 file.

```text
ASCII("TELIPHONES-RENDEZVOUS-ENROLMENT/1") || 0x00 || ASCII(PBX_ID) || 0x00 || ASCII(TOKEN)
```

Credential tokens are one-use, expire, are tied to the intended PBX ID and public key, and cannot register a transport binding by themselves. This operator workflow is distinct from protocol-level signed workstation binding registrations. Durable authority for actual TELIPHONES pairing, generation and revocation remains a future PBX adapter requirement.

## Upgrades and backups

Build a trusted source archive from reviewed code on a trusted machine and calculate its SHA-256 over the exact bytes. Transfer by a controlled channel and verify the digest through an independent trusted channel before running `sudo teliphones-rendezvous upgrade /secure/path/release.tar.gz --sha256 <hex>`. SHA-256 is not a digital signature and does not prove publisher identity if the archive and digest come from the same untrusted source. The archive must contain only `transport/` and its source must include `requirements.lock`. The tool does not fetch remote code. A protected state backup is created before switching. Existing runtime sessions may be interrupted by restart; no zero-interruption guarantee is made. On failed validation or health check the current symlink is restored to the old release and health is checked; review journal and backup before retry. Inactive failed releases are deliberately preserved and must be reconciled through a reviewed recovery procedure before uninstall inventory verification will pass.

For backup/restore, stop or coordinate service maintenance if a consistent identity snapshot is required. `backup` includes TLS private key and operator enrolment state; protect the file like root credentials. Transfer encrypted, verify integrity, retain at least one offline copy and test restoration in a disposable host. Restore makes a pre-restore backup first. Never send backups to public issue trackers.

## Uninstall and limitations

Default uninstall removes the systemd unit, CLI shim, active/release source and venv, preserving `/etc/teliphones-rendezvous`, `/var/lib/teliphones-rendezvous`, TLS identity files and backups. Explicit purge is irreversible and only affects those service-owned directories. The account/group are retained to avoid disrupting unknown ownership references. No firewall rules, apt packages, shared Python, Certbot installation, unrelated certificates or other services are removed.

This component remains a development reference, with in-memory attempt/binding state; restarts end sessions. It is not a production-ready public service. The installer/CLI still need live Debian 12/13 and Ubuntu 24.04 VM acceptance, interrupted-install fault injection, idempotent rerun, Certbot timer/deploy-hook validation, ownership/path security review, malicious archive and rollback tests under root, restore drills, and independent security/dependency review. ARM64 package installation, Internet capacity, real WireGuard, client adapters and end-to-end integration remain unverified. No client transport integration is delivered by these utilities.
