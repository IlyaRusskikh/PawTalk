# DM-04 live typing: blocked transport gate

## Current isolated qualification slice

The separate `typing-session-v1` now binds the conversation as well as the
exact pair, Relay, generation and single-use session ID. Its EC, signed and PQ
setup keys live in `typing-prekey-*-v1`; persistent ID reservations prevent
reuse by ordinary DM or another typing setup. Ordinary Signal prekeys cannot
open typing setup, and typing keys cannot provision an ordinary session. A
separate durable per-device ID reservation closes reuse of the same session ID
under another conversation, Relay or generation.

The `dm-typing-mutual-control.cjs` codec binds setup, response and confirmation
to the exact scope and original Signal packets. A two-device native probe sent
these three controls inside an already established ordinary libsignal E2EE
session, established the separate typing session, reopened both real SQLCipher
stores, and confirmed that the 64-slot budget and ordinary DM session survived.
It also rejected foreign scope, changed setup, duplicate key IDs and altered
control bytes. The protected `dm-typing-mutual-writer.cjs` now stores each
outgoing control ciphertext and envelope ID before handoff, reuses those exact
bytes after restart, rejects a changed retry, and writes the mutual record only
after the original response or confirmation is decrypted and verified. It
rechecks current authority immediately before commit. The native test revokes
authority at that boundary and confirms rollback of both the session ID and
outbox. A protected offer step now provisions distinct one-use keys and stores
the exact ordinary E2EE offer in one transaction. The other device checks the
offer against its pinned peer identity and current deadline before setup. A
separate control transport uses the existing authenticated mailbox for exact
saved-byte submit, fetch and ACK. The native test moves all four control phases
between two real SQLCipher profiles over a pinned loopback HTTPS fixture,
including a duplicate offer, altered ciphertext, wrong route, wrong identity
and changed envelope expiry. This fixture models the Relay mailbox; it is not
the installed Go Relay. Production still lacks ordinary inbox dispatch for
these controls, route/Host authority wiring and the qualified live provider.
No live typing HTTPS route or UI activation is open.

The production typing flag stays off. `FriendsTyping.tsx` already provides a
2-second publication interval and 5-second local display lifetime, but has no
authenticated native provider. The isolated `TypingLane` is a RAM-only,
4-second, single-use rendezvous prototype; it is not mounted on the HTTP
mailbox and cannot transmit a pulse. Its exact address now includes the Relay
generation, so a waiter from one generation cannot claim another's pulse.

The current libsignal binding exposes `hasCurrentSession()` and encrypts into
the SQLCipher transaction, but does not expose a stable session generation or
an authenticated forward-chain progress position. A local current session does
not establish that the other device has installed the same active session.
Ordinary end-to-end receipts authenticate a specific saved ciphertext, while
Relay ACK only settles the Relay copy. Neither the existing binding nor the
writer correlates such a receipt with all earlier ephemeral encryptions on the
same session generation and atomically retires a durable lost-pulse budget.
`requireWhisper` alone is not a mutual-session proof. Sending ephemeral
ciphertext now could exhaust skipped-message keys or advance a ratchet past
ordinary messages without a recoverable, bounded accounting rule.

Before enabling the HTTP receive lane, qualify the pinned libsignal binding
for a stable, opaque session-generation and forward-progress witness. Extend
the protected writer to atomically reserve a per-session budget before a
single network attempt, conservatively count ambiguous sends, and release
budget only on a recipient-authenticated ordinary-message witness proved to
follow those encryptions. Ensure competing ordinary messages, receipts and
files have priority. Bind a short receiver challenge and both authenticated
device credentials to the exact conversation and authorized Relay in a
bounded HTTPS request, then test two native clients, reordered ciphertext,
both ratchet directions, hostile Relay, process termination, physical storage
and ordinary DM regression. Do not mount the prototype until those gates pass.

The shared Go Relay HTTP handler `apps/server/membership_relay_mailbox_http.go`
is untouched by this isolated commit. Its request schema, dispatch, rate
admission and session/route checks are the precise DM-06 integration overlap;
make that change as a separate coordinated commit.

## Isolated Client path after the shared-ratchet audit

The Client now has a closed `typing-session-v1` namespace scoped to a random
session ID, exact device pair, Relay and generation. It does not modify the ordinary `session` records. An ID cannot be
reused after archiving. Live mode rejects PreKey, missing or archived current
sessions, and direct sends through ordinary `encryptMessage`. The separate send
primitive reserves at most 64 losses in the same SQLCipher transaction as the
libsignal state change. Ambiguous handoff consumes a slot; there is no automatic
release or counter reset.

The primitive requires a persisted `typing-mutual-v1` qualification for the
exact conversation, pair, Relay, generation and session ID. The isolated
writer can create this qualification after the protected E2EE control exchange;
no production dispatcher invokes it yet. This does not enable live pulses.

The next contract is to agree on a fresh ID and exact devices/Relay over the
ordinary authenticated E2EE channel; publish distinct one-time EC/PQ keys for
setup; obtain a peer-authenticated confirmation that setup was decrypted; and
persist bilateral qualification in a protected transaction. Revoking the
friendship, device or Relay invalidates it. Sending, retry and receive recheck
current authority. A replacement session needs a new ID and budget; archived
state is never accepted. Ordinary messages, receipts and files take priority.
Only then may the short receiver challenge and bounded RAM-only HTTPS lane be
connected under the EAR-11 limits.

Local real-libsignal checks used two independent transactional stores and
covered isolated setup, live PreKey and archived-session rejection. A separate
native SQLCipher probe covers reopen and physical plaintext inspection. Two
installed clients, HTTPS, Host/Relay authority and hostile Relay acceptance
remain open. Production typing stays off.
