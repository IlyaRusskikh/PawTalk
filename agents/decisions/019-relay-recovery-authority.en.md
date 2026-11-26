# 019 · Local recovery authority for DM Relay

[Русский](019-relay-recovery-authority.ru.md) · [Implementation ledger](../../architecture/friends-dm-implementation.en.md) · [Relay membership grants](017-relay-membership-metadata.en.md)

The owner accepted DEC-12 and DEC-13 on 26 November 2026. The decision applies to the v1 recovery behavior, host authority and downgrade restrictions in В115, В131–В139 and В147.

Keep an independent local recovery record outside the Server volume included in backups. Relay requires a local Manager or supported helper. The host checks the relay generation and authority checkpoint before admitting runtime operations. Pending or ambiguous transitions keep Relay closed. Existing Community operation retains its own policy and availability rules.

If authority freshness cannot be verified after restoration, put Relay in quarantine. An authorized host operator can explicitly start a new generation. Rotate generation credentials, isolate the previous queue and attachments, then reauthorize access from current verified sources. A restored grant or a new signature from an archived device cannot supply freshness on its own. Clients may retry from their local outboxes after verifying the new route. Live relay sessions are never restored.

After activation, the managed launcher enforces a minimum compatible recovery protocol. It refuses to start a Relay-unaware Server in place. Disabling Relay does not clear this requirement. The guarantee covers rollback of Server data when independent host evidence survives and is authenticated. An undetected rollback or clone of all local evidence remains possible without an independent witness.

Fault injection must establish behavior on both sides of host preparation, the Server commit and host finalization. Host-process privileges, storage durability, recovery after power loss and the compatibility floor require separate real platform verification. This decision leaves storage engine settings and dependency approvals open.
