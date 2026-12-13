# PawTalk architecture

[Русский](README.ru.md) · [Project](../README.md) · [User documentation](../docs/README.md)

This section describes the technical contracts of the **published API 2 release family**. Code on `main` may be ahead of a published tag: use immutable component release tags when assessing production compatibility.

- [System overview](overview.en.md) — components, responsibilities, runtime topology
- [Component map](components.en.md) — implementation ownership and entry points
- [API](api.en.md) — identity, admission and endpoint families
- [Data](database.en.md) — SQLite schema 2 and lifecycle
- [Security](security.en.md) — authentication, E2EE, trust and limitations
- [Networking](networking.en.md) — transport boundaries and ports
- [Audio](audio.en.md) — media flow, processing, encryption
- [Update trust](updates.en.md) — versions, manifests, signatures
- [Development](development.en.md) — build, local setup
- [Verification](verification.en.md) — test levels and claims
- [Releasing](releasing.en.md) — independent candidate/publication process

The authoritative detailed shapes remain [the server implementation](../apps/server), [schema SQL](../apps/server/membership.sql), [Client](../apps/client/windows/src) and [executable tests](../tests). Treat descriptions as a maintained map, **not** a replacement for verified contracts.

- [Development chat extensions](chat-features.en.md) — optional capabilities, encrypted avatars/polls, mention and activity metadata (development source).

- [Connection audit](connection-audit.en.md) — event delivery, retained polling and verification limits.

- [Friends and DM Relay](friends-dm-spec.en.md) · [Implementation ledger](friends-dm-implementation.en.md) · [Threat model](friends-dm-threat-model.en.md) — development specification and verification gates.
- [EAR-23 Host capacity migration](ear23-host-capacity.en.md) — accepted A+ architecture and remaining production gates.
