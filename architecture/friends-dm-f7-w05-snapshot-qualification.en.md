# F7 W05: native physical verification before startup

Status: QA contract. Production F7 startup, issuer, and reset remain disabled. Never run this fixture against a live installation.

`TestWindowsRelayV2StoppedSnapshotSCMNative` runs only with `PAWTALK_TEST_F7_W05_FIXTURE_JSON`. It explicitly `SKIP`s without that variable; with it set, missing LocalSystem rights or an invalid environment fails. Use a disposable direct ProgramData child named `PawTalk-F7-QA-` plus 16 lowercase hex characters, a separate demand-start Server SCM service, installed Manager/Server artifacts, and an exact Server build containing W05 `relay-v2-budget-broker-verify` at or after `2ab7f5a6`.

The JSON fixture stays outside Git and logs and has exactly these fields:

```json
{
  "root": "<absolute ProgramData QA directory>",
  "capacityKey": "<64 hex, disposable test Host MAC key>",
  "serverImageSha256": "<64 hex of exact installed Server bytes>",
  "checkpointLimits": {"attachmentLimit": 1, "totalLimit": 1800, "brokerLimit": 1600}
}
```

Limits must match the selected test installed policy. Before execution, the isolated installation contains a signed F7 Host CLEAN7, v5 split approval, F6→F7 marker and broker checkpoint, schema-5 SQLite, signed deny policy, a real ciphertext backlog in the old v1 stream, an empty v2 stream, and exact W05 ACL/metadata. The ordinary Relay is stopped. Use no production credentials or live profiles.

Under LocalSystem the test holds one enrolled launch fence. It checks stopped SCM, pins installed image/room, performs the first park and one-use W05 Server snapshot verifier, closes the first process and capabilities, rechecks Host, opens fresh capabilities, performs the second park, and closes it **without starting user Relay**. A bounded fingerprint of all original room files (up to 64 MiB/512 files) must match before and after. The Server fixture inspector additionally checks old v1 ciphertext and exact stream limits before and after. Repeat with a wrong physical digest, changed F7 head, missing checkpoint, and old generation: each must remain closed, with Community available only under a compatible Server without Relay.

A local run without the fixture checks only native Windows unit/MAC and the parked named-pipe process. It does not qualify SCM handoff, NTFS ACL, snapshot copy, queue preservation, or an installed client. Bind installed results to Manager and Server SHAs, installed executable hashes, and a disposable QA root. Record only fixed stage codes, never keys, paths, or ciphertext.
