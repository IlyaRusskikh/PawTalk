# EAR-18 outgoing friend-request withdrawal checkpoint

Status: **protected pre-preparation cancellation only; remote withdrawal and user interface remain open**.

`cancelUnstagedFirstContactIntent()` accepts the exact local profile, device, peer and request ID. In one protected transaction, it reads the canonical pending intent and checks the corresponding Friends proof outbox key. It removes the intent only while that key is absent. If a packet has been prepared, it returns `already-prepared` and leaves both records untouched: the packet may already have reached the recipient even when the Relay response was lost. A mismatched device or peer learns only `none`. The existing worker rechecks the intent before staging and sending, so a cancellation committed first prevents later preparation; a preparation committed first prevents cancellation.

The focused Node tests cover close/reopen, mismatched scopes, both serialized outcomes, a prepared packet, and writer-failure rollback. The test uses an in-memory or disposable ordinary SQLite adapter for the protected transaction contract; it is **not** a Windows SQLCipher, Signal or Go Relay integration. No production IPC or renderer action calls the new operation yet. The existing outgoing row after preparation is not withdrawn.

The owner decision remains whether v1 needs signed E2EE withdrawal after preparation. If so, the UI must distinguish a locally committed request to withdraw from a recipient-confirmed withdrawal, and concurrent acceptance must be resolved by a reviewed protocol contract. A local deletion or Relay acknowledgement cannot establish those facts. The architectural review packet is `plans/friends-dm/EAR-18-outgoing-request-withdrawal.ru.md` in ignored local QA storage.
