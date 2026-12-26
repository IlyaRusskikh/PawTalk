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
