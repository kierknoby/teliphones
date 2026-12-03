# TELIPHONES Rendezvous architecture and status

This document describes the optional self-hosted reference service in
[`transport/`](../transport/README.md) and its proposed future client integration.
It does not describe an operational FreePBX/Windows feature. The standalone
server implements authenticated control, IPv4 UDP candidate observation and an
opaque datagram relay between authenticated connections. This server-side
endpoint observation is not direct peer-to-peer NAT traversal. The Windows `IRendezvousProvider` interface in
`desktop/windows/src/core/Rendezvous.h` remains a local design seam: its
`DirectProvider` returns the endpoint from an approved request-bound PBX
response. There is no network adapter, PBX adapter, pairing schema v4, grant
issuer, automatic fallback orchestration, live WireGuard route or live system
acceptance. The current client is direct WireGuard only and reports when NAT or
firewall policy prevents a direct connection.

## Intended connection modes

| Mode | Intended behaviour | Current status |
|---|---|---|
| **Direct** | Existing direct WireGuard connection without rendezvous infrastructure. | Existing client path; still subject to reachable UDP and network policy. |
| **Automatic** | Direct connectivity/NAT traversal where possible, then encrypted relay fallback when permitted. | Design only; endpoint checks, client integration and fallback do not exist. |
| **Relay Only** | Outbound-only connections through an explicitly configured rendezvous server. | Design only; the server relay exists, but no client or PBX integration exists. |

The service is provider-independent and self-hostable. A single server can
enrol multiple PBX identities; local operator tools support enrolment,
revocation, certificate management, upgrades, protected backups and restoration.
No hosted provider, central service or subscription is required. Future client
integration requires the FreePBX administrator to configure the server and
securely enrol identities. The existing TELIPHONES pairing flow does not yet
distribute Rendezvous connection information. Until that work is implemented
and accepted, customers still need a reachable direct WireGuard UDP endpoint
and may need router port forwarding.

## Security boundaries

- The FreePBX broker's pairing/session authority remains the access authority.
- The Rendezvous server must never receive endpoint WireGuard private keys or
  decrypted management traffic. The intended relay carries end-to-end
  WireGuard-encrypted datagrams; the server can observe connection metadata and
  traffic volume, and can drop, delay or misrepresent candidate information.
- The provider cannot broaden `AllowedIPs`, create PBX management access or
	substitute for WireGuard authentication and the PBX management lease.
- No ordinary PBX administration or SSH port is to be exposed publicly by
	rendezvous. No particular hosted provider or third-party rendezvous service
	is required; operators may self-host the reference service.
- The current browser HTTPS hostname isolation is separate from rendezvous and
	remains limited to its documented scoped profile/resolver protections.

The reference service is optional, provider-neutral source in this single
TELIPHONES project; it is not a deployed public service, production-approved
offering or standards-compatible STUN/TURN/ICE server. The installer declares
Debian 12, Debian 13 and Ubuntu 24.04 LTS targets. The CI workflow is configured
for those platforms, including Ubuntu 24.04/Python 3.12; that Ubuntu job has not
yet been verified by a successful run. A recorded local run of the transport
suite passed 106 tests on Python 3.13. None of these facts establishes live-host
acceptance. See its
[protocol](../transport/PROTOCOL.md), [component guide](../transport/README.md),
[installation and operations guide](../transport/INSTALLATION.md)
and [security boundaries](../docs/SECURITY.md) for implementation details,
requirements and unresolved integration gates. Production readiness, capacity,
independent security review, real NAT traversal, source-policy compatibility,
native Windows acceptance and live FreePBX acceptance remain unestablished.
