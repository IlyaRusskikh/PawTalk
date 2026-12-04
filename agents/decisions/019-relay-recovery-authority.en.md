# 019 · Local recovery authority for DM Relay

[Русский](019-relay-recovery-authority.ru.md) · [Implementation ledger](../../architecture/friends-dm-implementation.en.md) · [Relay membership grants](017-relay-membership-metadata.en.md)

The owner accepted DEC-12 and DEC-13 on 26 November 2026. The decision applies to the v1 recovery behavior, host authority and downgrade restrictions in В115, В131–В139 and В147.

Keep an independent local recovery record outside the Server volume included in backups. A persistent Relay requires a local Manager or supported helper. The host checks the relay generation and authority checkpoint before admitting runtime operations. Pending or ambiguous transitions keep Relay closed. Existing Community operation retains its own policy and availability rules.

If authority freshness cannot be verified after restoration, put Relay in quarantine. An authorized host operator can explicitly start a new generation. Rotate generation credentials, isolate the previous queue and attachments, then reauthorize access from current verified sources. A restored grant or a new signature from an archived device cannot supply freshness on its own. Clients may retry from their local outboxes after verifying the new route. Live relay sessions are never restored.

After activation, the managed launcher enforces a minimum compatible recovery protocol. It refuses to start a Relay-unaware Server in place. Disabling Relay does not clear this requirement. The guarantee covers rollback of Server data when independent host evidence survives and is authenticated. An undetected rollback or clone of all local evidence remains possible without an independent witness.

Retained deny-policy files or an interrupted activation preserve the protocol 3 requirement for a managed Community start. If the Host floor exists, the launcher requires an exact qualified Server that meets both limits. If the Host floor is missing, the retained evidence keeps in-place launch closed until the floor can be verified. Checking this fence leaves all Host records intact and grants no Relay access.

The Linux Manager bridge recognizes retained Relay recovery records, including the floor, provisioning marker, checkpoint, reset and restore records, and deny-policy records. A legacy package cannot take over that installation through a Manager update or repair. With the installation record still present, normal maintenance uses the established compatibility checks. When only recovery evidence remains, install and backup restore wait for verified Host recovery before invoking a Manager from a backup or package. Windows uses the shipped controller for supported commands and its signed installer for Manager updates in this state.

First provisioning waits for an unfinished Host operation to be resolved. Before saving the floor, Manager checks that the installed Server and its configuration still match the inputs used to derive the initial Relay head.

The Linux bridge must contain this check before the expanded Manager is installed. The unchanged stable launcher can fall back to a controller that passes its protocol 1 self-test. Recovering a previous installation that still points to a controller predating the check requires separate verified maintenance.

Fault injection must establish behavior on both sides of host preparation, the Server commit and host finalization. Host-process privileges, storage durability, recovery after power loss and the compatibility floor require separate real platform verification. This decision leaves storage engine settings and dependency approvals open.

## Temporary rooms (В6, В49, В81)

On 4 December 2026 the owner approved the Windows Client as the local authority for the Relay of the temporary room it launches. The owner explicitly enables Relay for that room. Each launch creates an independent Relay identity, generation and admission scope. The room exposes the existing verified device and bilateral transport-consent checks. Access to Community alone does not grant Relay access.

The temporary Relay uses the embedded JetStream memory queue for ciphertext. Stopping the room loses that queue and closes its admission scope. The Client keeps unconfirmed outgoing data and can later use a separately verified route. Persistent Relay recovery continues to use the Manager or helper model above. When comparable routes are both eligible, the persistent route takes priority under В6. A Relay can describe its queue storage class in an authenticated session. Only an authenticated device receipt establishes delivery.

Acceptance includes starting a protected temporary room, explicitly admitting devices, observing the memory queue receipt, stopping the room before device delivery and reopening the sender's outbox. Starting another room on the same address must create a new generation and reject the previous room's credentials. The mounted Relay and full lifecycle still require this integrated verification.

## Own-device synchronization in a temporary room (В65, В92)

The owner chose explicit confirmation on both devices. Each device establishes its own protected Community session and then separately earns admission to the same Relay generation. The Relay verifies distinct Community device identities and both current devices in the same signed Friends roster. A reusable profile grant alone cannot satisfy these checks.

The two devices confirm one short-lived proposal. After the second confirmation the Relay records both directions atomically, scoped to the current enrollment evidence, roster and generation. Either device can revoke the pair. A witness, grant or roster change closes access to both directions, including on an existing session. The Relay learns the device pair and authorization metadata. Friendship evidence and synchronization payloads are confined to the encrypted device channel, and the approval transfers no Community permissions or active Signal session state.
