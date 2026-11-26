# 017 · Relay membership metadata and reserved capacity

[Русский](017-relay-membership-metadata.ru.md) · [Implementation ledger](../../architecture/friends-dm-implementation.en.md)

Owner decisions DEC-03 and DEC-05 were accepted on 26 November 2026 for В47, В76, В119–В120, В125, В139 and В147.

Store DM Relay authorization metadata in additive tables in the existing Server SQLite database. This lets the Community membership transaction revoke its exact relay authority and derived grants atomically. A separate SQLite database would isolate more storage load and require additional freshness and cross-store recovery semantics for this authority boundary. Ciphertext envelopes and temporary encrypted files have their own storage, quotas and reconciliation. The Community API and its data version remain compatible with additive metadata.

When a profile loses its Community basis, revoke that basis and its dependent grants. Keep independently authorized paths according to the relay policy. If this shifts an existing profile into a full external pool, keep its independent access, report the pool as over limit, and reject fresh external seats until capacity is available. This is separate from a relay ban, which denies relay access regardless of the surviving basis.

The authenticated enrollment mapping and its exact identity remain gated by the global identity contract. Activation must cover API 2, API 3 and migration/runtime paths without importing Community profile linking as trusted global identity. The same write transaction must prove the current binding and membership when it issues a member basis. On supported downgrade or restore, no stale authorization can become active without proof of current authority. Quarantine if proof is unavailable.

Verify atomic last-slot admission, alternate paths through a cascading revoke, a full external pool, downgrade and restore behavior, and behavior under relay load. Measure SQLite writer contention and Community chat/voice latency under bounded relay work. The decision sets the storage boundary and capacity policy. Runtime integrations and release claims require that evidence.

DEC-11 was accepted on 26 November 2026 for В75, В76 and В78. Each current Community authority can bind one Friends profile for membership-backed access at a given relay. Admission checks the binding in the same serialized write as the grant and its quota. Expiration of an individual grant releases its seat when no other live grant uses it. To change Friends profiles, explicitly end the prior membership binding. Independent grants follow their existing rules.

Older data can contain conflicting unended bindings. The relay evaluator rejects all membership-backed paths from that conflicting authority until the conflict is resolved. Independent grants remain subject to their own checks.
