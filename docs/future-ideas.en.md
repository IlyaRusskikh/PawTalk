# Future ideas

[Русский](future-ideas.ru.md) · [Historical source](https://github.com/IlyaRusskikh/PawTalk/blob/a1e1688cec443363825ba0988951d545fcf380ce/docs/FUTURE-IDEAS.md)

## IDEA-001 · Direct messages

The initial proposal used shared servers to forward ciphertext between peers. The [approved Friends and DM Relay specification](../architecture/friends-dm-spec.en.md) adds authorized external relays and supersedes the shared-membership restriction. See the [implementation ledger](../architecture/friends-dm-implementation.en.md) for development status.

## IDEA-002 · Research on independent server contributions to a DM key

The historical hypothesis combines contributions from multiple servers with a KDF. Each server initially knows its contribution, and clients cannot prove the server deleted it. The hypothesis requires explicit independence, secure delivery and non-collusion assumptions, as well as analysis of agreement, authentication, downgrade and key lifecycle. The approved Friends scope uses client-held secrets under В12 and В57.

## IDEA-003 · Split voice input and output

Future research could let one linked device play audio while another captures the microphone. Session control, latency, synchronization, PTT, mute, deafen, reconnection, echo and key distribution require design and verification.

## Other deferred work

P2P, mesh and federation, direct calls, group direct messages, and PWA/iOS/Android implementations remain outside the Friends and DM Relay delivery scope. The historical proposal to refresh the CPU and latency benchmarks for API 2 remains a measurement follow-up.
