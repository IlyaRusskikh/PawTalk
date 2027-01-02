# DM-04 live typing: blocked transport gate

Installed Main/IPC/renderer acceptance and its two-active-desktop requirement are specified in [the DM-04 installed acceptance note](friends-dm04-installed-typing-acceptance.en.md).

The installed QA flow now includes a separate two-profile typing test against the real Go Relay over pinned HTTPS, using the same unpublished installed Electron, libsignal and SQLCipher bytes as the attachment check. It covers pulse delivery, isolation of the ordinary Signal session, a lost Relay response, durable budget use, restart, process termination and inspection for plaintext storage. This new installed check has not run on the exact SHA yet; it does not activate stock typing or exercise Main/UI and the full adversarial matrix. Main wires the protected ordinary-delivery priority probe together with any future typing enablement and now explicitly retires the typing pair when its foreground history is revoked by blur, hide, lock or renderer loss. That lifecycle change has passed local bridge tests, not installed Client acceptance. `enableLiveTyping` remains `false`.

The unpublished NSIS QA builder can now enable both typing gates only in its exact Git-archived temporary Main and preload copies. It checks unique disabled source matches and production source SHA-256 before and after the build. Its existing native typing fixture still bypasses stock Main/IPC/renderer, so the report explicitly keeps `stockTypingMainUI: false`. A positive installed two-client UI path and hostile lifecycle checks remain mandatory before production activation; this QA-only build path has not run in an environment with MSVC and Windows Go on the current SHA.

On 2 January 2027, a separate source-native check of two SQLCipher profiles over the real Go Relay and pinned HTTPS passed on Windows. It additionally rejected challenge substitution, changed and replayed Signal packets, preserved delayed ordinary delivery in both directions, exhausted 64 protected slots without network progress, and kept that limit after reopening the database. Ordinary DM continued afterward. In one run, the two-client fixture peaked at 4 TLS connections; Electron RSS grew from 80.4 to 101.8 MB, and the client scenario took 7.0 s. These are QA fixture measurements, not installed-user or load limits. This source-native fixture now runs the entire control exchange through the real Go Relay ordinary mailbox and reopens SQLCipher between setup and response; it no longer seeds control state directly. It checks the saved response bytes and envelope identity after reopen, route revocation before setup dispatch, exact retry, and stock conversation driver send/receive. A revoked foreground pair is retired and must be opened anew after authorization returns. Stock Main/IPC/UI, the installed NSIS path, the full Client connection budget, and a hostile Relay throughout the lifecycle remain open. The old session budget must never reset: a new session requires a fresh ID and complete bilateral qualification.

## Current isolated qualification slice

The separate `typing-session-v1` now binds the conversation as well as the
exact pair, Relay, generation and single-use session ID. Its EC, signed and PQ
setup keys live in `typing-prekey-*-v1`; persistent ID reservations prevent
reuse by ordinary DM or another typing setup. Ordinary Signal prekeys cannot
open typing setup, and typing keys cannot provision an ordinary session. A
separate durable per-device ID reservation closes reuse of the same session ID
under another conversation, Relay or generation.

The `dm-typing-mutual-control.cjs` codec binds initiation, offer, setup,
response and confirmation to the exact scope and original Signal packets. A
two-device native probe sent these five controls inside an already established ordinary libsignal E2EE
session, established the separate typing session, reopened both real SQLCipher
stores, and confirmed that the 64-slot budget and ordinary DM session survived.
It also rejected foreign scope, changed setup, duplicate key IDs and altered
control bytes. The protected `dm-typing-mutual-writer.cjs` now stores each
outgoing control ciphertext and envelope ID before handoff, reuses those exact
bytes after restart, rejects a changed retry, and writes the mutual record only
after the original response or confirmation is decrypted and verified. It
rechecks current authority immediately before commit. The native test revokes
authority at that boundary and confirms rollback of both the session ID and
outbox. A protected initiation first generates a globally reserved random
session ID and introduces the exact conversation, device pair, Relay and
generation inside an ordinary Whisper packet. Its intent-bound outbox and the
receiver's envelope-bound inbox survive restart; an altered retry or expired
request fails closed. A protected offer step then provisions distinct one-use
keys and stores the exact ordinary E2EE offer in one transaction. The other
device checks the offer against its pinned peer identity and current deadline
before setup. A protected single active-initiation slot resolves the exact
scope by pair, conversation and route without scanning or permitting two live
setups. The slot expires with the invitation; used IDs remain tombstoned. A
production dispatcher must supply a durable initiation intent ID; a fresh ID
on retry would create a different Signal packet. The separate control
transport uses the existing authenticated mailbox for exact
saved-byte submit, fetch and ACK. The native test moves all five control phases
between two real SQLCipher profiles over a pinned loopback HTTPS fixture,
including a duplicate offer, altered ciphertext, wrong route, wrong identity
and changed envelope expiry. This fixture models the Relay mailbox; it is not
the installed Go Relay. Ordinary inbox dispatch is implemented behind a
disabled Client option; route/Host authority wiring and the qualified live provider remain open.
No live typing HTTPS route or UI activation is open.

The stock inbox derives the conversation ID from the verified friendship
episode and stages all five controls in its ordinary ordered Signal/SQLCipher
transaction. A protected exact-envelope receipt resolves retries before a
second Signal decrypt; it is written only with control state. A failed stage,
changed expiry, revoked pair or failed commit rolls back the ordinary ratchet.
The native two-profile probe covers the full control exchange and exact retry
through this hook. The Client option remains off by default. Installed Go Relay
and stock UI/provider qualification remain open.

The production typing flag stays off. `FriendsTyping.tsx` already provides a
2-second publication interval and 5-second local display lifetime, but has no
authenticated native provider. The closed `dm-typing-live-pulse.cjs` primitive
binds a receiver challenge, exact scope and short lifetime inside isolated
Signal, reserves the protected loss slot with encryption, limits sends in RAM
and makes one handoff without retry. It is not connected to the UI or a live
HTTPS route. The isolated `TypingLane` is a RAM-only, 4-second, single-use
rendezvous prototype; it is not mounted on the HTTP mailbox. Its exact address
includes the Relay generation, so a waiter from one generation cannot claim
another's pulse.

The ordinary libsignal session has no stable generation or authenticated
forward-chain progress witness. Relay ACK is only transport evidence. The
separate `typing-session-v1` therefore keeps ephemeral encryptions away from
ordinary messages and never releases its 64-slot loss budget. A local active
session alone still cannot prove mutual establishment; the authenticated
five-phase control transcript and protected mutual record provide that proof
for this isolated session. A new session needs a new random ID and fresh
bilateral qualification. The existing native test has not proved that the
installed Client and Go Relay preserve this contract under process termination
or a hostile Relay.

Before enabling live HTTP, bind a short receiver challenge and both current
device credentials to the exact conversation and authorized Relay. Qualify
active-only receive, no replay/retry/recovery of pulses, one simultaneous
send, a four-second wait and the existing global connection budget. Ordinary
messages, receipts and uploads must take priority. Test two installed clients,
reordered ciphertext, both ratchet directions, hostile Relay, process
termination, physical storage and ordinary DM regression.

The private Go handler in `membership_relay_typing_http.go` is not mounted on a
stock listener. Its strict TLS 1.3, HTTP/1.1 `wait`/`challenge`/`pulse` path
uses the existing TLS exporter binding and session credential. Each operation
checks the Host witness, exact sender or receiver grant, both current rosters,
the bilateral route and its exact revision while holding the room fence. The
receiver supplies a random challenge. The sender can look it up only for the
same route and can hand off one bounded ciphertext; the receiver is checked
again before seeing it. The lane stores no durable pulse. A TLS fixture checks
the private one-shot path, malformed requests, wrong challenge and revision;
it does not qualify the installed Server or a hostile Relay.

The stock mux must register `/api/dm/v1/typing` only after reserving one wait
connection per active Relay from the existing global connection budget and
sharing ordinary short-request slots and rate admission. The Client must use
the pinned HTTPS route and verify the challenge and packet after isolated
Signal decrypt. The closed `dm-typing-live-https.cjs` adapter now uses a
separate pinned TLS socket, authenticated by the existing begin/finish flow,
and the native fixture sends one pulse between two SQLCipher profiles. It
rejects a wrong pin and Relay scope before a typing request. This fixture is
not an installed Client. The stock foreground driver now opens one typing
direction at a time: send while composing, receive otherwise, closing the old
socket before switching. This removes two simultaneous typing sockets from
one window. The combined budget with ordinary connections, completion of old
socket closure, and ordinary-work priority still require installed Client
measurement before activation.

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
the stock inbox can write it when explicitly enabled, but no production
dispatcher enables that option yet. This does not enable live pulses.

The isolated writer and HTTPS fixture now exercise agreement on a fresh ID,
distinct EC/PQ setup keys, peer-authenticated confirmation and protected
bilateral qualification. The stock inbox runs these controls through the normal
E2EE receive transaction and rechecks friendship, exact devices and Relay
authority. Revoke, retry and restart still need installed
verification. A replacement session gets a new ID and budget; archived state
is never accepted. The short-challenge RAM-only HTTPS lane remains closed.

Local real-libsignal checks used two independent transactional stores and
covered isolated setup, live PreKey and archived-session rejection. A separate
native SQLCipher probe covers reopen and physical plaintext inspection. Two
installed clients, Go Relay HTTPS, Host/Relay authority and hostile Relay acceptance
remain open. Production typing stays off.
