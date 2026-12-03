package main

import (
	"net/http"
	"path"
)

const relayCapabilityPath = "/api/dm/v1/capabilities"

type relayCapabilityReply struct {
	Version      int      `json:"version"`
	RelayID      string   `json:"relayId"`
	GenerationID string   `json:"generationId"`
	Features     []string `json:"features"`
}

func relayCapabilityHTTPNamespace(value string) bool {
	return path.Clean(value) == relayCapabilityPath
}

// Capabilities describe the protocol configured at startup for a client that
// has already pinned this socket. They carry no liveness or access proof.
// Keep this path independent of Host IPC, SQLite and session authentication.
func (handler *relayMailboxHTTPHandler) serveCapabilities(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != relayCapabilityPath || r.RequestURI != relayCapabilityPath || r.URL.RawPath != "" ||
		r.URL.IsAbs() || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !relayMailboxTLSRequest(r) || !r.TLS.HandshakeComplete || !directRelayEnrollmentHeaders(r.Header) ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 ||
		len(r.Header.Values("Cookie")) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	mailbox, gate := handler.mailbox, handler.mailbox.gate
	if gate == nil || gate.runtime == nil || !gate.authority.valid() || gate.runtime.scope != gate.authority.scope {
		http.NotFound(w, r)
		return
	}
	scope := gate.authority.scope
	reply := relayCapabilityReply{Version: 1, RelayID: scope.RelayID, GenerationID: scope.GenerationID, Features: []string{}}
	if mailbox.broker != nil && mailbox.authorize != nil && mailbox.rosterPublisher != nil &&
		mailbox.rosterPublisher.gate == gate && mailbox.rosterPublisher.policy.valid(gate.authority.maxRows) &&
		mailbox.limits.MaxReservations > 0 && mailbox.limits.MaxEnvelopeBytes > 0 && mailbox.limits.MaxReservedBytes > 0 && mailbox.maxTTL > 0 {
		reply.Features = append(reply.Features, "mailbox")
	}
	if mailbox.directConsentIssueHTTPEnabled() {
		reply.Features = append(reply.Features, "direct-consent-issue")
	}
	if mailbox.consentSignalIdentityHTTPEnabled() {
		reply.Features = append(reply.Features, "consent-signal-identity")
	}
	if mailbox.consentPreKeyHTTPEnabled() {
		reply.Features = append(reply.Features, "consent-prekey")
	}
	if mailbox.consentReceiptHTTPEnabled() {
		reply.Features = append(reply.Features, "consent-receipt")
	}
	if mailbox.candidateConsentEnabled() {
		w.Header().Set(relayCandidateConsentHeader, "1")
	}
	if handler.temporaryEnrollment {
		w.Header().Set("PawTalk-Temporary-Room-Enrollment", "1")
	}
	_ = writeRelayMailboxHTTP(w, http.StatusOK, reply)
}
