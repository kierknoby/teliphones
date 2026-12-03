# TELIPHONES Rendezvous

**Optional, independently deployable reference service for authenticated
discovery and opaque datagram relay. Development only; not integrated into the
current TELIPHONES clients.**

This reference service implements the service-side portion of the proposed
[rendezvous architecture](../docs/RENDEZVOUS.md). It is provider-neutral,
optional and independent of the existing Remote Support gateway. It provides
authenticated control, observed IPv4 UDP endpoint discovery and an optional
outbound-only TLS WebSocket relay. It is not a standards-compatible STUN,
TURN or ICE server.

This component remains part of the TELIPHONES open-source project; it is
provider-independent and can be self-hosted without any third-party hosted
rendezvous provider. `install.py` and the `teliphones-rendezvous` operator CLI
provide installation on Debian 12, Debian 13 and Ubuntu 24.04 LTS, plus
enrolment, inspection, upgrade, backup, restore and uninstall commands. These
workflows have not been accepted on live hosts; see the detailed
[installation and operations guide](INSTALLATION.md). The systemd unit is
installed only when an operator runs the installer.

The service never installs a WireGuard interface, receives a WireGuard private
key, routes IP traffic, modifies a firewall or grants access to FreePBX. A
signed grant permits transport to the *one* approved participant, not PBX
management access. The PBX broker and endpoint WireGuard and session-policy
implementation remain the authority.

## Current status

Implemented and exercised by local TLS WebSocket/UDP integration tests:

- Separate Ed25519 identities and server challenges for PBXs and workstations.
- Out-of-band PBX public-key enrolment and expiring, signed workstation routing
  registrations. Unknown identities are rejected before the request reaches
  the broker. Online PBX-signed, short-lived grants
  bound to exact workstation, pairing binding, attempt, challenge, mode and
  generation; repeat authorisation renews only the same attempt.
- One mode per attempt. Direct-only grants cannot open relay channels and
  relay-only grants cannot disclose candidates.
- IPv4 UDP candidate observation from actual signed datagrams; candidate
  notifications travel only on the attempt's control channels, without an
  unauthenticated UDP response.
- Binary datagram relay between precisely two proof-of-possession authenticated
  channels, independent of control, no application payload interpretation.
- Bounded global and socket-source connection/authentication rates, pending
  attempts, separate UDP source tables, bounded queues, per-attempt and
  aggregate PBX/global relay budgets, and abusive-sender termination.
- Binding revocation or generation change, cancellation, lost channel, provider
  restart or expiry fences transport; no late grant resurrects an ended attempt.
- Private aggregate metrics, minimal liveness response, and
  validated TLS certificate and PBX enrolment reload with identity-specific
  fencing. The real daemon is exercised over local TLS sockets and signals.

**Not implemented or established:** PBX and Windows transport adapters, new
pairing schema v4, broker grant issuance/renewal, isolated PBX WireGuard
listener and firewall policy, authenticated peer-to-peer UDP checks, NAT
hole punching over the actual adapter socket, fallback orchestration,
native Windows integration, real WireGuard management traffic or live PBX
acceptance. The local tests use signed fixture identities and synthetic
datagrams. They do not establish security certification or universal NAT
traversal. No public instance is supplied, published or deployed.

## Requirements

- Python 3.11+ on Debian 12/13; Python 3.12+ on Ubuntu 24.04 LTS. The current
  dependency lock pins aiohttp 3.14.5, cryptography 50.0.2 and packaging 26.0
  with transitive artifact hashes in `requirements.lock`.
- Installation requires network access to the configured Python package index
  and only accepts artifacts whose hashes are present in that reviewed lock.
- A dedicated unprivileged Linux service account and a valid TLS server
  certificate/key for your chosen hostname. Normal hostname and certificate
  validation is required at both endpoints.
- Explicit registered PBX Ed25519 *public* keys; generate each private key on its
  owning PBX and protect it there. Never copy the private key to the provider.
- For a controlled public service, TCP 443 (TLS WebSocket) and a selected UDP
  observer port (default 51822) on the **provider**, not the customer's PBX.
  The example binds only to loopback and uses TCP 8443. No firewall changes
  are performed by this service. Outbound egress restrictions can still
  prevent connectivity.

Supported installer platforms are Debian 12, Debian 13 and Ubuntu 24.04 LTS.
The CI workflow is configured for Debian 12/Python 3.11, Debian 13/Python 3.13
and Ubuntu 24.04/Python 3.12 on x86_64, including a hash-locked dependency
install. A successful Ubuntu job has not been verified. This configuration does not
verify ARM artifacts or live host lifecycle behavior. Suggested initial host
sizing is
1 vCPU, 1 GiB RAM and 10 GiB storage, with a public IP and public DNS hostname.
These are planning estimates, not verified minimums or capacity guidance. The
service code has only been exercised on local fixtures; no end-to-end install
has been performed on these operating systems. The installer checks DNS and
occupied ports, asks the administrator to confirm network policy, does not
alter firewall rules and aborts on unsupported OS/architecture/resource
conditions. Debian and Ubuntu use the same apt package names (`python3`,
`python3-venv`, `python3-pip`, `systemd`, `iproute2`, `passwd`, `libc-bin` and
`apt`; `certbot` is required only for initial Let's Encrypt setup). The
installer uses the same service-account, systemd and filesystem conventions
on these platforms.

## Local review

From the repository root, with the dependencies already available:

```bash
python3 -B -m unittest discover -s transport/tests -v
python3 -B -m transport.server --help
```

The supplied tests generate ephemeral, locally trusted TLS material and signing
identities, bind only loopback sockets, and never contact a real PBX, external
provider or network. They validate the wire contract, access boundaries and
byte-preserving forwarding. The `--check-config` command validates configuration
and TLS material without starting listeners:

```bash
python3 -B -m transport.server --config /secure/path/config.json --check-config
```

Only after explicit operator authorisation for a disposable lab:

```bash
python3 -B -m transport.server --config /secure/path/config.json
```

The example configuration intentionally contains invalid enrolment placeholders.
Copy it to an operator-controlled location, set a valid unique provider ID,
enrol real independent PBX public identities using an authenticated out-of-band
process, and point at existing certificate files. Do not store operational
config, keys or logs in Git. The installer stores service config root-owned at
0640 (service-group readable); TLS private keys are root-owned at 0640 and
service-group readable; operator credential state is root-only at 0600. The
service offers no network enrolment, administration or key-generation endpoint.
Enrolment changes require the root-only local CLI and validated systemd reload.
The service accepts an empty enrolment list for emergency removal of all PBX
identities. Reconnects request a new registration and fresh transport grants.

A sample `systemd/teliphones-rendezvous.service` is supplied for review; the
installer writes its managed unit and enables the service after validation.
No production deployment is implied.

## Controlled operation and rotation

- The TLS listener directly observes client socket addresses. Do not put it
  behind an HTTP reverse proxy and treat forwarded-IP headers as security
  evidence; those headers are deliberately ignored. If the whole ingress
  comes through one address, the source limits apply to that address.
- Optional `limits` controls per-source active sockets, unauthenticated sockets,
  authentication rate and burst within bounded ranges. Do not raise them merely
  to conceal overload; shared NAT/office traffic may justify reviewed tuning.
  Host/cloud firewall and infrastructure protections remain necessary against
  raw TCP/TLS and distributed volumetric denial of service. TLS handshake
  timeout is 10 seconds and HTTP header/keepalive limits are restricted.
- `/healthz` exposes only liveness status (HTTP 503 if the UDP observer or expiry
  sweep is unhealthy), not internal identities or readiness of a particular PBX.
  Local metrics contain aggregate counters and gauges, not source IPs,
  pairing IDs, public keys, payloads or customer identities. Journal snapshots
  are recorded every 30 seconds by default; optionally configure
  `metrics_path` as an absolute file in a trusted service-owned directory
  (e.g. `/run/teliphones-rendezvous/metrics.json` when the sample unit creates
  it). Snapshots are atomically replaced with mode 0600. The interval is
  configurable from 5–300 seconds. No network metrics or administration
  endpoint is exposed. Enqueued datagrams are not confirmed delivery.
- For certificate renewal, stage a matched, currently valid certificate and
  private key using an operator-controlled update. Validate the intended config
  with `--check-config` before signalling a reload. The TLS context is built
  before replacing the live one; malformed/expired/not-yet-valid certificates,
  mismatched keys and invalid configuration are rejected. New TLS handshakes
  use the replacement context; established connections remain open. Clients
  still independently validate hostname and trust chain. TLS session tickets
  are disabled to avoid retaining ticket-based session resumption across rotation.
- For PBX signing-key rotation, change the enrolled public key after explicit
  out-of-band verification, validate the replacement and reload. Removed or
  changed PBX identities have all control, registrations and relay attempts
  fenced; unaffected identities keep their connections. The old key cannot
  register again. A fresh PBX control channel must register bindings again.
  The provider cannot restore old PBX-side authority; that belongs to the
  broker. A workstation signing-key or allowed-mode change requires a newly
  signed higher binding generation, which fences the previous attempt.
- On the dedicated, reviewed host, the sample unit's `ExecReload` sends SIGHUP.
  Successful signal delivery is **not** successful validation: require the
  journal's fixed "reload accepted" message, or investigate "reload rejected"
  (the previous configuration stays active). Listener/port/provider identity,
  source-limit or metrics settings require a controlled restart. No private key
  is transmitted to the service for enrolment; only its own TLS key is local.

## Protocol and next integration

See the [wire protocol](PROTOCOL.md), its fixture clients in
`tests/test_server.py` and the [implementation specification](../docs/RENDEZVOUS.md).
The client's maximum approved policy may permit both direct and relay, but the
broker selects and signs just one mode per attempt. Automatic fallback must
stop the direct attempt and request a fresh relay attempt.
An authenticated relay connection or discovery event never substitutes for the
PBX's independent WireGuard authentication and management lease.

## Operational limitations

The service keeps routing registrations, revocation fences, attempts, candidate metadata and recent attempt tombstones
only in memory. A restart ends all attempts. The real PBX must maintain durable
revocation/generation/replay authority for its own grants; the provider's
in-memory replay cache is insufficient as a substitute. A provider can see
connection metadata and traffic volume, can drop or delay traffic and can
misrepresent candidate information. Clients must authenticate their actual
peers and the PBX grant independently.

Bounds are development defaults and not a capacity guarantee. Local
concurrency coverage exercises sixteen simultaneous relay sessions across two PBXs over 50 TLS
WebSockets, exchanging 1,024 datagrams with exact byte/isolation checks; this
is not a supported user count or Internet throughput benchmark. The listener is
IPv4-only. Internet-facing TLS/socket exhaustion, dependency/security review,
certificate rotation, monitoring, abuse handling and capacity testing are
release gates. A controlled host/network policy is needed to limit pre-HTTP
connection and TLS-handshake denial-of-service. No client-provided WebSocket
forwarding target is accepted. TCP relay may incur head-of-line blocking;
it is designed for management, not voice/media.

No routine access log, datagram payload log or candidate address log is
generated by the server; operators must also review any upstream proxy,
firewall and infrastructure logging. Health returns only protocol and status.

## Installation, administration and recovery

See [INSTALLATION.md](INSTALLATION.md) for executable commands and operational
contract. The installer and CLI are implemented and covered by local and
container-based tests, but their host-level lifecycle is not yet verified on
Debian or Ubuntu. Do not
treat them as accepted for production until the documented live-host,
fault-injection, rollback, restore and independent security reviews pass.

### Intended integration status

Future client work is described in the [architecture document](../docs/RENDEZVOUS.md):
**Direct** remains available without rendezvous; **Automatic** is intended to
try a direct path and use relay only when explicitly permitted; **Relay Only**
is intended to use outbound connections through an enrolled server. These
modes are design intentions, not current FreePBX or Windows choices. The
administrator is intended to configure the server hostname and complete
enrolment; the existing pairing flow is intended to give Windows the required
connection information automatically. Windows users are not intended to
manage router forwarding, manually configure WireGuard or enrol separately.
That integration milestone is outstanding. End-to-end WireGuard encryption is
intended to remain intact; this service does not contain endpoint private keys
or decrypt management traffic.

Outstanding acceptance includes review of the installation
and administrative contract; full lifecycle fault-injection tests; certificate
renewal and credential expiry/rotation validation; live disposable-host
acceptance on Debian 12/13 and Ubuntu 24.04; real WireGuard, PBX and Windows integration; policy/isolation
verification; independent security and dependency review; and live capacity
and operational acceptance. Existing automated service tests are not evidence
of production readiness.

Licence: part of TELIPHONES, GPL-3.0-or-later. Retain the repository's licence
and trademark notices when distributing source.
