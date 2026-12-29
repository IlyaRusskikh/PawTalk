# DM-04 live typing: blocked transport gate

The production typing flag stays off. `FriendsTyping.tsx` already provides a
2-second publication interval and 5-second local display lifetime, but has no
authenticated native provider. The isolated `TypingLane` is a RAM-only,
4-second, single-use rendezvous prototype; it is not mounted on the HTTP
mailbox and cannot transmit a pulse.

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
exact pair, Relay, generation and session ID. **Production code cannot create
that qualification yet.** The test creates it synthetically only to exercise
isolation and atomicity. This is not a completed control-message protocol and
does not enable live pulses.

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
covered isolated setup, live PreKey and archived-session rejection, and no
ordinary Signal state changes. The budget's atomicity has a transactional
test. Native SQLCipher, two installed clients, HTTPS, Host/Relay authority and
hostile Relay acceptance remain open. Production typing stays off.
