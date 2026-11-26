# Friends and DM Relay implementation ledger

[Русский](friends-dm-implementation.ru.md) · [Specification](friends-dm-spec.en.md) · [Historical backlog](../docs/future-ideas.en.md)

Community baseline is public main `8c8427ec3bf459a8139a4e67f99871a81d663e67`. The implementation branch starts from the existing engineering bootstrap `762dc7ce774d399b1821056e79983d198781222b`, which adds workflow rules above that baseline. The initial status is development in progress.

| Task | Requirement IDs | Prerequisites | Owner and files | State and evidence |
| --- | --- | --- | --- | --- |
| A0 | В15, В64, В98, В100, В137–В142, В150–В155, В156–В161 | None | Lead, UX, QA; architecture, plans | Baseline audit in progress. Historical backlog restored. Preserve both message-delete paths, API 2/3, Community access, linking, voice and screen sharing. |
| A1 | В12, В17, В26, В56–В74, В145, В148–В149 | A0 source baseline | Security; threat model; future Client main storage and crypto | Threat model in progress. Implementation depends on root and crypto decision, vetted library, validated local DB and prekey behavior. |
| A2 | В6, В49–В52, В81, В84, В131–В133, В146–В147 | A0 source baseline | Lead; isolated JetStream experiment; future Server broker and files | Pending native crash, file and memory queue, reject-new, TTL, ACK, durability and cross-target evidence. |
| A3 | В5, В37, В39–В47, В54–В55, В75–В78, В116–В127, В130, В136 | A0, A1 identity contract; A2 for broker wiring | Backend; future Server relay and grant store | Pending versioned API and principal contract, quota/cascade races and old/new behavior. |
| A4 | В1–В4, В7–В9, В13, В16, В18–В38, В43–В48, В53–В55, В79–В80, В87–В88, В129–В130, В143–В144 | A1 and A3 contracts for transport and trust | Client domain; future platform-independent friendship and routes | Pending verified contact, block and presence behavior, route policy and fair connection pooling. |
| A5 | В6, В10–В13, В23–В25, В48, В51–В52, В56–В74, В81–В94, В111–В113, В147 | A1, A2, A3, A4 contracts | Client/Backend; future durable delivery, media and sync | Pending transactional outbox/inbox, per-device authenticated receipts, deduplication, cleanup, revocation and interruption recovery. |
| A6 | В14–В16, В21, В31–В33, В53, В95–В115, В128–В129, В140, В150 | A0 UX baseline; A3–A5 contracts | Frontend; future ServerApp integration and DM UI | Pending desktop states and real Electron acceptance with existing chat, voice and sharing. |
| A7 | В40, В115–В125, В131–В135, В139, В141–В142, В147 | A2–A3 lifecycle contract | Manager; future Linux and Windows host surfaces | Pending rollback/quarantine evidence, lifecycle checks, resource measurements and separate host authority. |
| A8 | В136–В155, В162–В167, В180 | Working blocks and final candidate | Lead, independent Security/Regression Reviewer and QA; tests and RU/EN docs | Pending T0–T4, real integration, release-peers, native/container/hardware/external checks and review. |
| A9 | В168–В179, EAR-01–05 | Ongoing | Lead; branch, ledger, assignment and owner decision records | Branch and first separate Security, UX and QA assignments created. |

Initial contract revision is draft 0. No wire format, cryptographic suite, database seam, Manager host API or production dependencies have cleared their gates. The dependency path to encrypted delivery runs through A1 and A2, then A3–A5; A6 and A7 can proceed when their respective contracts are fixed. Preserve single-writer ownership and record accepted decisions and environment-specific evidence before advancing each gate.

### First implementation block

- A0 has separate baseline and acceptance artifacts. Plain and protected Community renderer fixtures passed in RU/EN with the added normal/Shift-delete assertions. These renderer fixtures use synthetic server data. Real voice, screen sharing and mixed-version integration remain open.
- A1 has a bilingual threat model. EAR-01 is awaiting owner-mediated advice on the global root, recovery, library and prekeys. A2 has owner authorization for a separate JetStream experiment under DEC-02.
- A3 has a draft authorization contract and a tested capacity rule for distinct active profiles and member reserves. The rule expects trusted counts and a surrounding transaction. Grant persistence, membership coupling and concurrency are still open.
- A4 has an independently reviewed and tested local route selector, with immediate revocation fallback, a manual preference, and sticky switching. The initial automatic policy uses a 15-second observation window and dual RTT thresholds of 35 ms and 20 percent. It still requires trusted route snapshots and real integration.
