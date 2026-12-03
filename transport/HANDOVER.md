# TELIPHONES Rendezvous integration handover

This standalone reference service is integrated under `transport/` as an
optional component of the existing TELIPHONES open-source project. It is not a
separate repository, a hosted service, or a release. The service-side protocol,
hardening and regression tests came from the supplied source handover; source
behaviour was retained. A new interactive installer, operator CLI and lifecycle
utilities have since been implemented; they remain unaccepted on live supported
hosts and do not provide FreePBX or Windows client integration.

## Existing implementation evidence

The server implements TLS WebSocket control and opaque datagram relay, an IPv4
UDP endpoint observer, Ed25519 identities/challenges, signed PBX bindings and
attempt grants, expiry and revocation fencing, bounded resources, private
aggregate telemetry, validated TLS/enrolment reload, and a hardened sample
systemd unit. Existing regression tests exercise local fixture identities,
TLS sockets and synthetic datagrams. Tests do not establish live WireGuard,
external capacity, end-to-end NAT traversal or client integration.

The source now includes pinned direct requirements and a hash-locked dependency
graph. CI-level checks exercise the regression suite and hash-locked dependency
install in Debian 12/Python 3.11, Debian 13/Python 3.13 and Ubuntu 24.04/Python
3.12 containers on x86_64. These checks are not live-host acceptance, ARM wheel
validation, live installer acceptance, or production acceptance.

## Proposed commit summary

Integrate the TELIPHONES Rendezvous reference server and document its current
security boundaries, operational gaps and future integration status.

Run the regression tests with Python 3.11 or later and dependencies installed
from `requirements.lock`:

```text
python3 -B -m unittest discover -s transport/tests -v
```

## Not delivered / acceptance blockers

The installer, CLI and operations guide are present. Automated tests cover the
service, enrolment primitives, permission handling, Certbot staging fixtures,
backup archive contents and safe extraction. They do not establish acceptance
of a full root install, live upgrade/rollback, restore, uninstall or Certbot
renewal on Debian or Ubuntu. See `INSTALLATION.md` for exact current commands and
remaining acceptance gates. The systemd unit is installed only by operator
action. The service stores attempts and bindings in memory, and
administration/enrolment is out of band.

FreePBX and Windows adapters, pairing schema v4, grant issuance/renewal,
WireGuard interface integration, source-policy and firewall isolation, direct
NAT traversal orchestration, real relay-only acceptance, native Windows
integration, external capacity testing and independent security review remain
separate work. Do not describe the component as production-ready. No genuine
disposable-VM or live-system acceptance on Debian 12, Debian 13 or Ubuntu 24.04
was run as part of this repository integration.

No network service, firewall changes, package installation, certificate
operation, identity generation, system account creation or deployment is
performed by importing the source.
