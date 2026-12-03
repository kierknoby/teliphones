# TELIPHONES rendezvous protocol 1

**Hardened development wire contract for the reference service.**
Mandatory routing registrations and request-generation binding supersede the
initial prototype contract. No deployed client used that prototype; adapters
must implement this updated contract.
This is not the existing FreePBX broker protocol (12) nor a shipped pairing
schema. The PBX and Windows adapters must implement this contract separately,
with real authority enforced by the PBX.

## Encoding and trust

All control frames are UTF-8 JSON objects on TLS WebSocket connections.
Protocol: `teliphones-rendezvous/1`. The relay has two independent WebSocket
connections for each endpoint involved in an attempt (control and data);
the PBX can multiplex control for multiple attempts. TLS certificate/hostname
validation is mandatory; unauthenticated plaintext HTTP is rejected.
Clients must connect only to their administrator-approved provider origin.
The provider requires no WireGuard, SSH or management credentials.

Signed objects have a field called `signature` containing the unpadded,
canonical base64url encoding of a 64-byte Ed25519 signature. Sign the byte
sequence:

1. ASCII `TELIPHONES-RENDEZVOUS/1` followed by one NUL byte.
2. ASCII JSON of the exact object with `signature` removed, keys sorted
   lexicographically, no whitespace (separators `,` and `:`), UTF-8
   characters escaped as required by Python `ensure_ascii=True`. All the
   signed field values in this protocol are restricted to ASCII strings,
   integers, and the mode array.

No duplicate keys, extraneous keys, non-finite numbers, noncanonical base64url,
booleans in integer fields, or unexpected enum values are accepted. IDs named
`attempt_id`, `binding_id`, `challenge` and `nonce` are canonical base64url
encodings of 16 random bytes (22 characters). Transport public keys are
canonical base64url encodings of raw 32-byte Ed25519 public keys (43 characters).
Provider/PBX IDs are 1–64 ASCII characters matching
`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`. Timestamp fields are integer UTC Unix
seconds; synchronize clocks. Signed messages must be within five seconds of
the service's wall clock. Grants last at most 60 seconds, and are enforced
using monotonic deadlines after validation. Generation is an integer >= 1.

A workstation signing key is independent of the PBX transport public key and
of all WireGuard/SSH identities. The PBX's configured enrollment public key
is the only key allowed to register its control connection or sign its
authorisations. The workstation controls only its own signing key; the real
PBX must recognise it from administrator-approved, durable pairing state.

## Establish control

Connect to `wss://<approved-origin>/v1/control`. There are no query-string
credentials. The server sends:

```json
{"type":"challenge","protocol":"teliphones-rendezvous/1","provider_id":"example-provider","challenge":"<random-id>","expires_in":10}
```

Angle bracket values below are illustrative placeholders, not valid wire values.
Reply within ten seconds. The server issues a fresh challenge for every socket.

### PBX registration

Send a signed object with exactly the following fields:

```json
{
  "type":"auth","protocol":"teliphones-rendezvous/1",
  "provider_id":"example-provider","role":"pbx","pbx_id":"example-pbx",
  "challenge":"<server-challenge>","issued_at":1796284800,"signature":"<signature>"
}
```

The provider verifies the enrolled key; success is
`{"type":"registered","protocol":"teliphones-rendezvous/1"}`.
Duplicate registration is rejected without displacing the active one.
One persistent registered control connection receives attempt requests,
and loss of that connection ends all associated attempts and clears all
registrations for that PBX. A changed enrolment key also fences its exact
control connection, registrations and attempts. Other PBX sessions are unaffected.

### Register approved routing bindings (required)

Before a workstation may request an attempt, its registered PBX control
channel must publish a short-lived signed routing registration. This is an
abuse-prevention prefilter, **not** a transport grant or management lease.
The PBX only publishes explicitly approved, currently eligible bindings.

```json
{
  "type":"binding","protocol":"teliphones-rendezvous/1",
  "provider_id":"example-provider","pbx_id":"example-pbx",
  "challenge":"<current-PBX-control-challenge>",
  "binding_id":"<broker-issued-binding>","workstation_key":"<raw-public-key>",
  "generation":1,"modes":["direct","relay"],
  "issued_at":1796284800,"expires_at":1796285100,"signature":"<signature>"
}
```

The provider verifies the registered PBX signature, current control challenge,
source identity, canonical key, mode, generation and timestamp. An enrolled
PBX signing key cannot be reused as a workstation key. Maximum registration
lifetime is 300 seconds, additionally bounded by actual pairing expiry.
Keep the registration refreshed while eligible (recommended renewal around
120 seconds for a 300-second lifetime). Acknowledgement:
`{"type":"binding-registered","binding_id":"<id>","generation":1}`.
If the registration capacity is exhausted, the service returns
`{"type":"binding-denied","binding_id":"<id>","reason":"capacity"}`; it
does not silently evict another binding.

Same-generation renewal must preserve the key and allowed modes and have
strictly later issue and expiry times. An identical fresh message is
idempotent and never extends expiry. A higher signed generation replaces the
registration and fences its old transport attempt; a lower generation,
changed same-generation key/mode, or stale registration is rejected. The
new generation is also bound into the workstation's signed request, so an
obsolete profile cannot silently acquire that generation's grant.
Registration renewal alone never extends a transport grant.

To remove or revoke a binding, the registered PBX sends:

```json
{
  "type":"unbind","protocol":"teliphones-rendezvous/1",
  "provider_id":"example-provider","pbx_id":"example-pbx",
  "challenge":"<current-PBX-control-challenge>","binding_id":"<id>",
  "generation":1,"issued_at":1796284801,"signature":"<signature>"
}
```

The generation is at least the last registered generation. A valid unbind
fences the affected attempt, returns
`{"type":"binding-removed","binding_id":"<id>","generation":1}` and
retains a bounded revocation fence for 300 seconds. Expired routing
registrations likewise fence any pending/active attempt; their last
generation is retained for up to another 300 seconds. Re-registration after
an explicit revoke requires a higher generation while that fence exists.
Registrations/fences are deliberately ephemeral. The PBX's durable
revocation journal, key/policy checks and pairing generation remain the
authority across provider restart, connection loss and tombstone expiry.
Re-establish fresh registrations using the new control challenge on reconnect.

### Workstation attempt

Send a signed object with exactly:

```json
{
  "type":"auth","protocol":"teliphones-rendezvous/1",
  "provider_id":"example-provider","role":"workstation","pbx_id":"example-pbx",
  "challenge":"<server-challenge>","issued_at":1796284800,
  "binding_id":"<broker-issued-binding>","attempt_id":"<new-random-id>",
  "workstation_key":"<raw-public-key>","modes":["direct","relay"],"generation":1,
  "signature":"<signature>"
}
```

Mode arrays are canonically one of `["direct"]`, `["relay"]` or
`["direct","relay"]`. Client should request the precise intended mode for
each attempt; the server will allow only one selected mode per grant.
The service first requires a live routing registration matching the exact
PBX, binding, workstation key, generation and requested-mode subset. Unknown
or wrong-key/generation/mode requests are denied without contacting the PBX.
A verified proof of possession is not approval. The service returns
`{"type":"pending","attempt_id":"<id>"}` and forwards the *entire* signed
request unchanged as `{"type":"attempt","request":{...}}` to the registered PBX
control channel. The PBX has ten seconds to approve or deny. It must
independently verify the workstation signature, request freshness, approved
binding, stored transport key, requested mode, durable generation, expiry,
replay state, isolated listener readiness, source policy and revocation.
The attempt ID must be new even after service restart; the provider's bounded
in-memory recent-attempt cache does not replace broker replay authority.

### PBX approval and renewal

From its registered control channel, send exactly this signed object:

```json
{
  "type":"grant","protocol":"teliphones-rendezvous/1",
  "provider_id":"example-provider","pbx_id":"example-pbx",
  "binding_id":"<broker-issued-binding>","attempt_id":"<attempt-id>",
  "workstation_key":"<request-workstation-key>",
  "request_challenge":"<original-workstation-control-challenge>",
  "generation":1,"modes":["relay"],
  "issued_at":1796284800,"expires_at":1796284860,"signature":"<signature>"
}
```

The provider checks binding, key, challenge, registered PBX, lifetime, and
signature. The generation must match registration and request; expiry must
not outlast registration expiry. Exactly **one** mode is selected, within the
workstation's requested modes, its registered modes and the broker's real approval. The full grant is forwarded unchanged
to the workstation as `{"type":"authorised","grant":{...}}`. Both adapters
must verify the same grant independently against their trusted PBX key,
policy, expected attempt and generation. This is a transport lease only.
No data or candidate observation is accepted until approval. Both the
routing registration and transport grant must remain live.

Renew by sending another signed grant with the same identities, attempt,
generation, key, challenge and mode, but strictly greater issued and expiry
times. Expiry must never exceed pairing authority; renewal must recheck PBX
policy. Start renewal roughly every 20 seconds for a 60-second transport
grant. Never accept an invalid, expired or stale renewal; generation or mode
change requires an ended attempt and a fresh authorisation. Service expiry
is independent of the actual management lease.

To deny, the PBX sends `{"type":"deny","attempt_id":"<id>"}`. Either control
participant may cancel its own attempt with
`{"type":"cancel","attempt_id":"<id>"}`. PBX receives
`{"type":"ended","attempt_id":"<id>","reason":"<fixed-reason>"}` best-effort;
the workstation and relay data channels close. Control disconnect also ends
its associated attempt(s). Do not assume notification delivery; endpoints
must enforce their local deadlines, broker revocations and teardown.
Invalid authenticated control may disconnect its socket and all owned attempts.
Unknown/late responses cannot re-create an attempt.

## Direct mode: UDP observer

Using the **same external UDP socket that will carry direct traffic**, each
adapter sends to the administrator-approved observer listener (default UDP
51822) a signed UTF-8 JSON packet:

```json
{
  "type":"discover","protocol":"teliphones-rendezvous/1",
  "provider_id":"example-provider","role":"workstation","pbx_id":"example-pbx",
  "binding_id":"<binding-id>","attempt_id":"<attempt-id>",
  "generation":1,"nonce":"<new-random-id>","issued_at":1796284800,
  "signature":"<signature>"
}
```

The PBX sends the same schema with role `pbx` and its own signature.
The service verifies signed identity and a live direct-mode grant, time,
fresh nonce and rate limits. It learns the candidate from the actual packet's
IPv4 source address and UDP source port. No user-provided address field is
accepted. Only global IPv4 candidates are shared in normal mode; a specifically
configured loopback-only test listener permits loopback candidates for tests.
The service sends no UDP reply. It sends the same observation to both roles
over their authenticated attempt control channels:

```json
{"type":"candidate","attempt_id":"<id>","generation":1,"role":"workstation","address":"198.51.100.30","port":53000,"observed_at":1796284800,"expires_at":1796284815}
```

(The documentation address above is illustrative, not a real candidate.)
Candidates expire within 15 seconds and never beyond the signed transport
grant. Reject expired observations using the absolute expiry, not time since
receipt; queued expired observations are discarded by the provider. Refresh
with new signed discovery
nonces; stale/replayed discoveries are ignored, relay-only grants cannot
observe candidates. Candidate observations are not proof of reachability,
peer identity, or independently verified public IP for FreePBX source policy.
Adapters must perform bounded authenticated endpoint checks on that same
socket, verify bidirectional connectivity, then carry opaque WireGuard
datagrams. This peer-to-peer client protocol/check logic is not implemented
by the provider. No discovery response or candidate permits arbitrary target
scanning, broad sharing or access.

## Relay mode: data connections

Each participant connects to `wss://<same-origin>/v1/data` while its
control connection and signed relay-mode grant are live. Fresh challenge
same format as control. Sign exactly:

```json
{
  "type":"data-auth","protocol":"teliphones-rendezvous/1",
  "provider_id":"example-provider","role":"workstation","pbx_id":"example-pbx",
  "binding_id":"<binding-id>","attempt_id":"<attempt-id>","generation":1,
  "challenge":"<fresh-data-socket-challenge>","issued_at":1796284800,
  "signature":"<signature>"
}
```

PBX role signs with registered PBX key; workstation with original request key.
The service checks exact binding, role, generation and live relay grant,
and admits at most one data connection per role. Success initially sends
`{"type":"data-ready","attempt_id":"<id>"}`; after both attach, both receive
`{"type":"relay-ready","attempt_id":"<id>"}`. Do not begin forwarding before
relay-ready. A live data channel is context-bound to a single role/attempt;
there is no per-datagram arbitrary destination or routing header.

After ready, **one binary WebSocket message = one opaque WireGuard UDP
datagram**, lengths 1–2048 bytes inclusive. Byte boundaries and content are
preserved; no WireGuard payload is decoded. No textual traffic/control,
destination addresses, empty or oversized datagrams are permitted on the
data stream. Frames exceeding limits after authentication terminate the
attempt. Traffic before the other data role attaches, over limits or under
queue pressure may be dropped. The receiving adapter passes the exact datagram
to its verified local WireGuard peer socket; it never treats it as a command
or IP packet. Use the correct validated WireGuard MTU; the provider's bound
does not determine a safe tunnel MTU. A lost data channel ends the attempt
and both data roles, requiring fresh authorisation on reconnect.

## Current service bounds

| Resource | Limit |
|---|---:|
| Auth/control socket message | 8,192 bytes |
| UDP discovery message | 2,048 bytes |
| Binary relay datagram | 2,048 bytes |
| Simultaneous upgraded connections | 256 |
| Concurrent attempts | 128 globally, 16 per PBX, one per binding |
| Pending unauthorised attempts | 4 per PBX |
| Routing registrations/fences | 2,048 globally, 128 per PBX |
| Initial attempt rate | 2/s per PBX (burst 8), 1/s per binding (burst 3) |
| Unauthenticated upgraded sockets | 48 globally, 8 per source by default |
| Per-source upgraded sockets / auth | 64, 8/s burst 24 by default (configurable within bounds) |
| Source tables | 4,096 each TCP and UDP, idle entries age out after 120s |
| Recent attempt cache | 4,096, retained for 120 seconds after teardown |
| Per outbound channel queue | 32 messages, bounded send timeout |
| Relay per sender | 128 KiB/s and 256 datagrams/s, bounded bursts |
| Sustained sender abuse | 128 consecutive sender-limit drops terminates attempt |
| Relay aggregate per PBX | 1 MiB/s and 2,048 datagrams/s |
| Relay aggregate global | 8 MiB/s and 8,192 datagrams/s |
| UDP per source | 8/s, burst 16 |
| UDP observation global | 200/s, burst 400 |
| Valid discovery per role/attempt | 2/s, burst 4; last 64 nonces |
| Control global / per channel | 400/s / 20/s, bounded bursts |

These are conservative reference service defaults, not a performance claim.
TLS handshake timeout is 10 seconds; pre-upgrade HTTP header and keepalive
limits are bounded. Raw TCP/TLS and pre-upgrade HTTP traffic still need
independent infrastructure protection in an exposed deployment. The provider keeps no durable routing registrations, sessions or private
signing credentials for either peer. Provider restart drops all sessions.
No unauthenticated UDP responses or arbitrary forwarding API are available.

## Test vectors and interoperability

`tests/test_protocol.py` exercises canonical encoding, malformed payloads,
Ed25519 signatures and tampering. `tests/test_server.py` provides executable
fixture clients for every supported flow using real TLS WebSockets and UDP
loopback. The fixtures are not the production adapters. Portability and security
acceptance must include independently implemented clients, actual WireGuard
datagrams and real network conditions before the protocol is considered final.
