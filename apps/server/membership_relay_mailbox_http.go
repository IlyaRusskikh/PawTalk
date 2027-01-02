package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayMailboxHTTPPath            = "/api/dm/v1/mailbox"
	relayMailboxCiphertextLimit     = 256 * 1024
	relayMailboxRequestLimit        = ((relayMailboxCiphertextLimit + 2) / 3 * 4) + 2048
	relayMailboxRequestTimeout      = 5 * time.Second
	relayMailboxStorageHeader       = "PawTalk-Relay-Storage"
	relayMailboxSessionMaxAgeHeader = "PawTalk-Relay-Session-Max-Age-Ms"
)

type relayMailboxCredentialWithMaxAge struct {
	value    any
	maxAgeMS int64
}

type relayMailboxHTTPHandler struct {
	mailbox                    relayDeviceMailbox
	typing                     http.Handler // nil until Host capability and native qualification
	requestRate                *relayRequestRate
	enrollment                 *relayEnrollmentHTTPPolicy
	slots                      chan struct{}
	transferSlots              chan struct{}
	storageClass               string
	temporaryEnrollment        bool
	temporaryOwnDeviceConsents *temporaryOwnDeviceConsents
	inboxCursors               relayInboxCursors[relaypolicy.DeviceEnvelopeKey]
	ownDeviceCursors           relayInboxCursors[relaypolicy.DeviceEnvelopeKey]
	friendCursors              relayInboxCursors[relaypolicy.FriendRequestInboxKey]
	opaqueFriendCursors        relayInboxCursors[relaypolicy.OpaqueFriendPrototypeCursor]
	opaqueFriendReceiptCursors relayInboxCursors[relaypolicy.OpaqueFriendReceiptCursor]
}

// The caller must register this only for a qualified, supervised Relay. Slots
// bound simultaneous request bodies and room-fence contenders before any auth
// work. A public listener also needs per-peer admission and connection bounds.
func newRelayMailboxHTTPHandler(mailbox relayDeviceMailbox, maxInFlight int) http.Handler {
	if maxInFlight <= 0 {
		return http.NotFoundHandler()
	}
	handler := &relayMailboxHTTPHandler{mailbox: mailbox, slots: make(chan struct{}, maxInFlight),
		requestRate: newRelayRequestRate(standardRelayRequestRateLimits(), time.Now)}
	if broker, ok := mailbox.broker.(*embeddedRelayBroker); ok && mailbox.gate != nil {
		if stream, err := relaypolicy.DeviceMailboxBrokerStreamID(mailbox.gate.authority.scope); err == nil && stream == broker.streamID {
			handler.storageClass = broker.mailboxStorageClass
		}
	}
	if mailbox.attachments != nil && maxInFlight >= 2 {
		// Reserve capacity within the existing total for short mailbox requests.
		handler.transferSlots = make(chan struct{}, maxInFlight/2)
	}
	return handler
}

type relayMailboxCiphertextReply struct {
	Ciphertext  []byte `json:"ciphertext"`
	ExpiresAtMS int64  `json:"expiresAtMs"`
}

type relayMailboxHTTPRequest struct {
	op, profileID, deviceID, rosterHead       string
	scopes                                    relayRequestScope
	nonce, signature                          string
	senderID, senderDeviceID, envelopeID      string
	recipientID, recipientDeviceID            string
	expiresAtMS                               int64
	routeRevision                             int64
	ciphertext                                string
	digest                                    string
	objectID                                  string
	attachmentIDs                             []string
	ciphertextBytes                           int64
	offset                                    *int64
	cursor                                    *string
	signalPublicKey                           string
	knownRevision                             int64
	knownHead                                 string
	preKeyProof                               json.RawMessage
	readReceiptCapabilityProof                relayReadReceiptCapabilityProof
	capabilityFeature                         string
	requestID, friendCode, codeID             string
	requesterID                               string
	clientNonce                               string
	eventDigest                               string
	includeRouteExpiry                        bool
	terminalOwnDeviceLookup                   bool
	anchorDigest, attemptID, ticket           string
	consentDigest                             string
	siblingDeviceID, replacesDigest           string
	rendezvousID, peerProfileID, peerDeviceID string
	grantID                                   string
	opaqueBearer                              string
	rosterPublicationProof                    json.RawMessage
	rosterPublicationAncestors                []json.RawMessage
	commonCommunityRaw                        json.RawMessage
	requestCommitmentRaw                      json.RawMessage
	decisionGenesisRaw                        json.RawMessage
	decisionTransferRaw                       json.RawMessage
	decisionAckRaw                            json.RawMessage
	decisionConfirmationRaw                   json.RawMessage
	holderCapabilitiesRaw                     json.RawMessage
	holderCapabilities                        []relayFriendDecisionV7HolderRequest
	commonCommunity                           relayCommonCommunityRequest
	commonCommunityStored                     relayCommonCommunityStoredRequest
	sharedCommunityConsentRaw                 json.RawMessage
	sharedCommunityConsent                    relaySharedCommunityConsentAction
	sharedCommunityConsentQuery               relaySharedCommunityConsentQuery
}

func readRelayMailboxHTTPRequest(body io.Reader) (relayMailboxHTTPRequest, error) {
	var request relayMailboxHTTPRequest
	fields := map[string]any{
		"op": &request.op, "profileId": &request.profileID, "deviceId": &request.deviceID,
		"rosterHead": &request.rosterHead, "scopes": &request.scopes, "nonce": &request.nonce,
		"signature": &request.signature, "senderId": &request.senderID, "senderDeviceId": &request.senderDeviceID,
		"envelopeId": &request.envelopeID, "recipientId": &request.recipientID, "recipientDeviceId": &request.recipientDeviceID,
		"expiresAtMs": &request.expiresAtMS, "ciphertext": &request.ciphertext, "digest": &request.digest, "cursor": &request.cursor,
		"routeRevision": &request.routeRevision,
		"knownRevision": &request.knownRevision, "knownHead": &request.knownHead,
		"signalPublicKey": &request.signalPublicKey, "requestId": &request.requestID, "friendCode": &request.friendCode, "codeId": &request.codeID, "proof": &request.preKeyProof,
		"requestCommitment":    &request.requestCommitmentRaw,
		"decisionGenesis":      &request.decisionGenesisRaw,
		"decisionTransfer":     &request.decisionTransferRaw,
		"decisionAck":          &request.decisionAckRaw,
		"decisionConfirmation": &request.decisionConfirmationRaw,
		"holderCapabilities":   &request.holderCapabilitiesRaw,
		"requesterId":          &request.requesterID, "includeRouteExpiry": &request.includeRouteExpiry,
		"clientNonce":  &request.clientNonce,
		"eventDigest":  &request.eventDigest,
		"anchorDigest": &request.anchorDigest, "attemptId": &request.attemptID, "ticket": &request.ticket,
		"consentDigest":   &request.consentDigest,
		"siblingDeviceId": &request.siblingDeviceID, "replaceDigest": &request.replacesDigest,
		"rendezvousId": &request.rendezvousID, "peerProfileId": &request.peerProfileID, "peerDeviceId": &request.peerDeviceID,
		"grantId": &request.grantID, "roster": &request.rosterPublicationProof,
		"opaqueBearer":           &request.opaqueBearer,
		"ancestors":              &request.rosterPublicationAncestors,
		"commonCommunity":        &request.commonCommunityRaw,
		"sharedCommunityConsent": &request.sharedCommunityConsentRaw,
		"feature":                &request.capabilityFeature,
		"objectId":               &request.objectID, "attachmentIds": &request.attachmentIDs,
		"ciphertextBytes": &request.ciphertextBytes, "offset": &request.offset,
	}
	decoder := json.NewDecoder(body)
	open, err := decoder.Token()
	if err != nil || open != json.Delim('{') {
		return request, errRelaySessionDenied
	}
	seen := make(map[string]bool, 7)
	var nullTargetField bool
	for decoder.More() {
		name, err := decoder.Token()
		key, ok := name.(string)
		target := fields[key]
		if err != nil || !ok || target == nil || seen[key] {
			return request, errRelaySessionDenied
		}
		switch key {
		case "recipientDeviceId", "knownRevision", "knownHead", "replaceDigest":
			// The target lookup distinguishes empty/zero from JSON null.
			var raw json.RawMessage
			if decoder.Decode(&raw) != nil || json.Unmarshal(raw, target) != nil {
				return request, errRelaySessionDenied
			}
			nullTargetField = nullTargetField || string(raw) == "null"
		default:
			if decoder.Decode(target) != nil {
				return request, errRelaySessionDenied
			}
		}
		seen[key] = true
	}
	closeToken, err := decoder.Token()
	if err != nil || closeToken != json.Delim('}') {
		return request, errRelaySessionDenied
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return request, errRelaySessionDenied
	}

	var expected []string
	switch request.op {
	case "begin":
		expected = []string{"profileId", "deviceId", "rosterHead", "scopes"}
	case "finish":
		expected = []string{"nonce", "signature"}
	case "releaseSession":
		expected = []string{}
	case "publishRoster":
		expected = []string{"grantId", "roster", "signature"}
		if seen["ancestors"] {
			if count := len(request.rosterPublicationAncestors); count == 0 || count > relayRosterPublicationAncestorLimit {
				return request, errRelayRosterDenied
			}
			expected = append(expected, "ancestors")
		}
	case "getOwnRoster":
		expected = []string{"profileId", "deviceId", "grantId", "knownRevision", "knownHead", "signature"}
	case "proveCommonCommunity":
		if len(request.commonCommunityRaw) == 0 || len(request.commonCommunityRaw) > 4096 {
			return request, errRelaySessionDenied
		}
		var err error
		request.commonCommunity, err = decodeRelayCommonCommunityRequest(request.commonCommunityRaw)
		if err != nil {
			return request, errRelaySessionDenied
		}
		expected = []string{"commonCommunity"}
	case "proveCommonCommunityV3":
		if len(request.commonCommunityRaw) == 0 || len(request.commonCommunityRaw) > 8192 {
			return request, errRelaySessionDenied
		}
		var err error
		request.commonCommunityStored, err = decodeRelayCommonCommunityStoredRequest(request.commonCommunityRaw)
		if err != nil {
			return request, errRelaySessionDenied
		}
		expected = []string{"commonCommunity"}
	case "recordSharedCommunityConsent":
		if len(request.sharedCommunityConsentRaw) == 0 || len(request.sharedCommunityConsentRaw) > 4096 {
			return request, errRelaySessionDenied
		}
		var err error
		request.sharedCommunityConsent, err = decodeRelaySharedCommunityConsentAction(request.sharedCommunityConsentRaw)
		if err != nil {
			return request, errRelaySessionDenied
		}
		expected = []string{"sharedCommunityConsent"}
	case "readSharedCommunityConsent":
		if len(request.sharedCommunityConsentRaw) == 0 || len(request.sharedCommunityConsentRaw) > 2048 {
			return request, errRelaySessionDenied
		}
		var err error
		request.sharedCommunityConsentQuery, err = decodeRelaySharedCommunityConsentQuery(request.sharedCommunityConsentRaw)
		if err != nil {
			return request, errRelaySessionDenied
		}
		expected = []string{"sharedCommunityConsent"}
	case "submit":
		expected = []string{"recipientId", "recipientDeviceId", "envelopeId", "expiresAtMs", "ciphertext"}
	case "submitClosureControl":
		expected = []string{"recipientId", "recipientDeviceId", "consentDigest", "ticket", "expiresAtMs", "ciphertext"}
	case "pendingClosureControl":
	case "fetchClosureControl":
		expected = []string{"senderId", "senderDeviceId", "consentDigest", "ticket"}
	case "ackClosureControl":
		expected = []string{"senderId", "senderDeviceId", "consentDigest", "ticket", "digest"}
	case "submitOwnDeviceSync", "submitOwnDeviceContent":
		expected = []string{"recipientId", "recipientDeviceId", "envelopeId", "expiresAtMs", "ciphertext", "routeRevision"}
	case "claimOwnDeviceSyncPreKey", "claimOwnDeviceContentPreKey":
		expected = []string{"senderDeviceId", "recipientDeviceId", "routeRevision", "attemptId"}
	case "publishOwnDeviceSyncPreKey", "publishOwnDeviceContentPreKey":
		expected = []string{"proof"}
	case "lookupOwnDeviceSync", "lookupOwnDeviceContent":
		expected = []string{"scopes", "senderDeviceId", "recipientDeviceId"}
	case "publishOwnDeviceSyncIdentity", "publishOwnDeviceContentIdentity":
		expected = []string{"scopes", "rosterHead", "signalPublicKey", "signature"}
	case "submitWithAttachments":
		expected = []string{"recipientId", "recipientDeviceId", "envelopeId", "expiresAtMs", "ciphertext", "attachmentIds"}
	case "reserveAttachment", "reserveAttachmentV2":
		expected = []string{"requestId", "recipientId", "recipientDeviceId", "envelopeId", "expiresAtMs", "ciphertextBytes", "digest"}
	case "fetchAttachment":
		expected = []string{"senderId", "senderDeviceId", "envelopeId", "objectId", "offset"}
	case "fetchAttachmentReference":
		expected = []string{"senderId", "senderDeviceId", "envelopeId", "objectId"}
	case "attachmentUploadOffset", "finishAttachmentUpload":
		expected = []string{"objectId"}
	case "issueFriendCode", "revokeFriendCode":
		expected = []string{"codeId"}
	case "issueOpaqueFriendCapability", "issueOpaqueFriendControlCapability":
		if nullTargetField || !validHexID(request.recipientID, 64) ||
			!validHexID(request.recipientDeviceID, 64) || !validHexID(request.requestID, 64) ||
			request.expiresAtMS <= 0 || request.expiresAtMS > relayHostSafeInteger {
			return request, errRelaySessionDenied
		}
		expected = []string{"recipientId", "recipientDeviceId", "requestId", "opaqueBearer", "expiresAtMs"}
	case "submitOpaqueFriendEvent":
		if nullTargetField || !validHexID(request.recipientID, 64) ||
			!validHexID(request.recipientDeviceID, 64) || !validHexID(request.requestID, 64) ||
			!validHexID(request.envelopeID, 64) || request.expiresAtMS <= 0 ||
			request.expiresAtMS > relayHostSafeInteger {
			return request, errRelaySessionDenied
		}
		expected = []string{"recipientId", "recipientDeviceId", "requestId", "envelopeId", "opaqueBearer", "expiresAtMs", "ciphertext"}
	case "pendingOpaqueFriendEvent":
		expected = []string{"cursor"}
	case "fetchOpaqueFriendEvent":
		expected = []string{"senderId", "envelopeId"}
	case "ackOpaqueFriendEvent":
		expected = []string{"senderId", "envelopeId", "digest"}
	case "submitOpaqueFriendReceipt":
		if nullTargetField || !validHexID(request.recipientID, 64) ||
			!validHexID(request.recipientDeviceID, 64) || !validHexID(request.requestID, 64) ||
			!validHexID(request.envelopeID, 64) || request.expiresAtMS <= 0 ||
			request.expiresAtMS > relayHostSafeInteger {
			return request, errRelaySessionDenied
		}
		expected = []string{"recipientId", "recipientDeviceId", "requestId", "envelopeId", "expiresAtMs", "ciphertext"}
	case "pendingOpaqueFriendReceipt":
		expected = []string{"cursor"}
	case "fetchOpaqueFriendReceipt":
		expected = []string{"senderId", "requestId", "envelopeId"}
	case "ackOpaqueFriendReceipt":
		expected = []string{"senderId", "requestId", "envelopeId", "digest"}
	case "submitFriend":
		expected = []string{"recipientId", "requestId", "friendCode", "expiresAtMs", "ciphertext"}
	case "submitDeviceFriend":
		expected = []string{"recipientId", "recipientDeviceId", "requestId", "friendCode",
			"expiresAtMs", "ciphertext", "rosterHead", "signalPublicKey", "signature"}
		if seen["requestCommitment"] {
			expected = append(expected, "requestCommitment")
		}
	case "confirmFriendDecisionGenesis":
		expected = []string{"requesterId", "requestId", "decisionGenesis"}
		if len(request.decisionGenesisRaw) < 2 || len(request.decisionGenesisRaw) > 2048 {
			return request, errRelaySessionDenied
		}
	case "observeFriendDecisionHost":
		expected = []string{"requesterId", "requestId", "digest", "clientNonce"}
		if !validHexID(request.requesterID, 64) || !validHexID(request.requestID, 64) ||
			!validHexID(request.digest, 64) || !validHexID(request.clientNonce, 64) {
			return request, errRelaySessionDenied
		}
	case "observeFriendEventFenceOutcomeV7":
		expected = []string{"requesterId", "requestId", "eventDigest", "clientNonce"}
		if !validHexID(request.requesterID, 64) || !validHexID(request.requestID, 64) ||
			!validHexID(request.eventDigest, 64) || !validHexID(request.clientNonce, 64) {
			return request, errRelaySessionDenied
		}
	case "beginFriendDecisionTransfer":
		expected = []string{"requesterId", "requestId", "decisionTransfer"}
		if len(request.decisionTransferRaw) < 2 || len(request.decisionTransferRaw) > 2048 {
			return request, errRelaySessionDenied
		}
	case "beginFriendDecisionTransferV7":
		expected = []string{"requesterId", "requestId", "decisionGenesis", "decisionTransfer"}
		if len(request.decisionGenesisRaw) < 2 || len(request.decisionGenesisRaw) > 2048 ||
			len(request.decisionTransferRaw) < 2 || len(request.decisionTransferRaw) > 2048 ||
			request.decisionGenesisRaw[0] != '{' || request.decisionTransferRaw[0] != '{' {
			return request, errRelaySessionDenied
		}
	case "ackFriendDecisionTransferV7":
		expected = []string{"requesterId", "requestId", "decisionGenesis", "decisionTransfer", "decisionAck"}
		if len(request.decisionGenesisRaw) < 2 || len(request.decisionGenesisRaw) > 2048 ||
			len(request.decisionTransferRaw) < 2 || len(request.decisionTransferRaw) > 2048 ||
			len(request.decisionAckRaw) < 2 || len(request.decisionAckRaw) > 2048 ||
			request.decisionGenesisRaw[0] != '{' || request.decisionTransferRaw[0] != '{' ||
			request.decisionAckRaw[0] != '{' {
			return request, errRelaySessionDenied
		}
	case "confirmFriendDecisionTransferV7":
		expected = []string{"requesterId", "requestId", "decisionGenesis", "decisionTransfer", "decisionAck", "decisionConfirmation"}
		if len(request.decisionGenesisRaw) < 2 || len(request.decisionGenesisRaw) > 2048 ||
			len(request.decisionTransferRaw) < 2 || len(request.decisionTransferRaw) > 2048 ||
			len(request.decisionAckRaw) < 2 || len(request.decisionAckRaw) > 2048 ||
			len(request.decisionConfirmationRaw) < 2 || len(request.decisionConfirmationRaw) > 2048 ||
			request.decisionGenesisRaw[0] != '{' || request.decisionTransferRaw[0] != '{' ||
			request.decisionAckRaw[0] != '{' || request.decisionConfirmationRaw[0] != '{' {
			return request, errRelaySessionDenied
		}
	case "ackFriendDecisionTransfer":
		expected = []string{"requesterId", "requestId", "decisionTransfer", "decisionAck"}
		if len(request.decisionTransferRaw) < 2 || len(request.decisionTransferRaw) > 2048 ||
			len(request.decisionAckRaw) < 2 || len(request.decisionAckRaw) > 2048 {
			return request, errRelaySessionDenied
		}
	case "claimFriendDecisionSuccessorPreKey":
		expected = []string{"requesterId", "requestId", "decisionTransfer", "decisionAck"}
		if len(request.decisionTransferRaw) < 2 || len(request.decisionTransferRaw) > 2048 ||
			len(request.decisionAckRaw) < 2 || len(request.decisionAckRaw) > 2048 {
			return request, errRelaySessionDenied
		}
	case "claimFriendDecisionSuccessorPreKeyV7":
		expected = []string{"requesterId", "requestId", "decisionGenesis", "decisionTransfer", "decisionAck"}
		if len(request.decisionGenesisRaw) < 2 || len(request.decisionGenesisRaw) > 2048 ||
			len(request.decisionTransferRaw) < 2 || len(request.decisionTransferRaw) > 2048 ||
			len(request.decisionAckRaw) < 2 || len(request.decisionAckRaw) > 2048 ||
			request.decisionGenesisRaw[0] != '{' || request.decisionTransferRaw[0] != '{' ||
			request.decisionAckRaw[0] != '{' {
			return request, errRelaySessionDenied
		}
	case "issueFriendDecisionSuccessorControl":
		expected = []string{"requesterId", "requestId", "decisionTransfer", "decisionAck", "opaqueBearer", "expiresAtMs"}
		if len(request.decisionTransferRaw) < 2 || len(request.decisionTransferRaw) > 2048 ||
			len(request.decisionAckRaw) < 2 || len(request.decisionAckRaw) > 2048 ||
			request.expiresAtMS <= 0 || request.expiresAtMS > relayHostSafeInteger {
			return request, errRelaySessionDenied
		}
	case "issueFriendDecisionSuccessorControlV7":
		expected = []string{"requesterId", "requestId", "decisionGenesis", "decisionTransfer", "decisionAck", "opaqueBearer", "expiresAtMs"}
		if len(request.decisionGenesisRaw) < 2 || len(request.decisionGenesisRaw) > 2048 ||
			len(request.decisionTransferRaw) < 2 || len(request.decisionTransferRaw) > 2048 ||
			len(request.decisionAckRaw) < 2 || len(request.decisionAckRaw) > 2048 ||
			request.decisionGenesisRaw[0] != '{' || request.decisionTransferRaw[0] != '{' ||
			request.decisionAckRaw[0] != '{' ||
			request.expiresAtMS <= 0 || request.expiresAtMS > relayHostSafeInteger {
			return request, errRelaySessionDenied
		}
	case "issueFriendDecisionV7HolderCapabilities":
		expected = []string{"requesterId", "requestId", "digest", "decisionGenesis", "holderCapabilities", "expiresAtMs"}
		if !validHexID(request.requesterID, 64) || !validHexID(request.requestID, 64) ||
			!validHexID(request.digest, 64) ||
			len(request.decisionGenesisRaw) < 2 || len(request.decisionGenesisRaw) > 2048 ||
			request.decisionGenesisRaw[0] != '{' ||
			request.expiresAtMS <= 0 || request.expiresAtMS > relayHostSafeInteger {
			return request, errRelaySessionDenied
		}
		var entries []json.RawMessage
		if json.Unmarshal(request.holderCapabilitiesRaw, &entries) != nil || len(entries) < 1 || len(entries) > 17 {
			return request, errRelaySessionDenied
		}
		previous := ""
		bearers, nonces := make(map[string]bool, len(entries)), make(map[string]bool, len(entries))
		for _, raw := range entries {
			if _, err := decodeRelayDenyPolicyObject(raw, "recipientDeviceId", "opaqueBearer", "clientNonce"); err != nil {
				return request, errRelaySessionDenied
			}
			var holder relayFriendDecisionV7HolderRequest
			if json.Unmarshal(raw, &holder) != nil {
				return request, errRelaySessionDenied
			}
			if !validHexID(holder.RecipientDeviceID, 64) || holder.RecipientDeviceID <= previous ||
				!validHexID(holder.ClientNonce, 64) || bearers[holder.OpaqueBearer] ||
				nonces[holder.ClientNonce] {
				return request, errRelaySessionDenied
			}
			if _, err := opaqueFriendBearerDigest(holder.OpaqueBearer); err != nil {
				return request, errRelaySessionDenied
			}
			previous = holder.RecipientDeviceID
			bearers[holder.OpaqueBearer], nonces[holder.ClientNonce] = true, true
			request.holderCapabilities = append(request.holderCapabilities, holder)
		}
	case "confirmFriendDecisionTransfer":
		expected = []string{"requesterId", "requestId", "decisionTransfer", "decisionAck", "decisionConfirmation"}
		if len(request.decisionTransferRaw) < 2 || len(request.decisionTransferRaw) > 2048 ||
			len(request.decisionAckRaw) < 2 || len(request.decisionAckRaw) > 2048 ||
			len(request.decisionConfirmationRaw) < 2 || len(request.decisionConfirmationRaw) > 2048 {
			return request, errRelaySessionDenied
		}
	case "acknowledgeFriend":
		expected = []string{"senderId", "requestId", "digest"}
	case "submitFriendResolution":
		expected = []string{"requesterId", "requestId", "expiresAtMs", "ciphertext"}
	case "fetchFriendResolution":
		expected = []string{"requestId"}
	case "acknowledgeFriendResolution":
		expected = []string{"requestId", "digest"}
	case "fetchFriend", "getFriendIdentity":
		expected = []string{"senderId", "requestId"}
	case "getFriendRosterChain":
		expected = []string{"senderId", "requestId", "knownRevision", "knownHead", "rosterHead"}
	case "getFriendTarget":
		if nullTargetField {
			return request, errRelaySessionDenied
		}
		expected = []string{"recipientId", "friendCode", "requestId", "knownRevision", "knownHead", "recipientDeviceId"}
	case "pending", "pendingFriend":
		expected = []string{"cursor"}
	case "pendingOwnDeviceSync", "pendingOwnDeviceContent":
		expected = []string{"senderDeviceId", "routeRevision"}
		if seen["cursor"] {
			expected = append(expected, "cursor")
		}
	case "claimPreKey":
		expected = []string{"recipientId", "recipientDeviceId", "requestId", "friendCode"}
	case "claimConsentPreKey":
		expected = []string{"digest", "attemptId"}
	case "publishConsentReceipt":
		expected = []string{"digest", "ciphertext"}
	case "getConsentReceipt":
		expected = []string{"digest"}
	case "publishPreKey":
		expected = []string{"proof"}
	case "publishReadReceiptCapability", "publishStandbyCapability", "publishFileGalleryCapability":
		proof, err := parseRelayReadReceiptCapabilityProof(request.preKeyProof)
		if err != nil {
			return request, errRelaySessionDenied
		}
		request.readReceiptCapabilityProof = proof
		expected = []string{"proof"}
	case "publishFilePreviewCapability":
		expected = []string{"proof"}
	case "publishIdentity":
		expected = []string{"rosterHead", "signalPublicKey", "signature"}
	case "fetch", "getIdentity":
		expected = []string{"senderId", "senderDeviceId", "envelopeId"}
	case "fetchOwnDeviceSync", "fetchOwnDeviceContent":
		expected = []string{"senderId", "senderDeviceId", "envelopeId", "routeRevision"}
	case "acknowledge":
		expected = []string{"senderId", "senderDeviceId", "envelopeId", "digest"}
	case "acknowledgeOwnDeviceSync", "acknowledgeOwnDeviceContent":
		expected = []string{"senderId", "senderDeviceId", "envelopeId", "digest", "routeRevision"}
	case "confirmDirectConsent", "confirmAlternateConsent", "lookupDirectConsent", "lookupDirectConsentV2", "getConsentSignalIdentity":
		expected = []string{"digest"}
	case "getReadReceiptCapability", "getFileGalleryCapability", "getFilePreviewCapability":
		if !validHexID(request.digest, 64) {
			return request, errRelaySessionDenied
		}
		expected = []string{"digest"}
	case "getStandbyCapability":
		if !validHexID(request.digest, 64) || !validRelayStandbyCapability(request.capabilityFeature) {
			return request, errRelaySessionDenied
		}
		expected = []string{"digest", "feature"}
	case "issueDirectConsentRefresh", "getTemporarySiblingReactivationEligibility", "issueTemporarySiblingReactivation":
		if !validHexID(request.digest, 64) {
			return request, errRelaySessionDenied
		}
		expected = []string{"digest"}
	case "getDirectConsentRefreshRoster", "getAlternateConsentRoster":
		if nullTargetField || !validHexID(request.digest, 64) || !validHexID(request.knownHead, 64) ||
			request.knownRevision < 1 || request.knownRevision > relayHostSafeInteger {
			return request, errRelaySessionDenied
		}
		expected = []string{"digest", "knownRevision", "knownHead"}
	case "getTemporarySiblingConsentRoster":
		if nullTargetField || !validHexID(request.digest, 64) || request.knownRevision < 0 ||
			request.knownRevision > relayHostSafeInteger || (request.knownRevision == 0 && request.knownHead != "") ||
			(request.knownRevision > 0 && !validHexID(request.knownHead, 64)) {
			return request, errRelaySessionDenied
		}
		expected = []string{"digest", "knownRevision", "knownHead"}
	case "confirmDirectConsentRefresh", "getRefreshedConsentReceipt", "getDirectConsentRefreshCompletion":
		if !validHexID(request.digest, 64) || !validHexID(request.anchorDigest, 64) || request.digest == request.anchorDigest {
			return request, errRelaySessionDenied
		}
		expected = []string{"digest", "anchorDigest"}
	case "confirmTemporarySiblingReactivation":
		if !validHexID(request.digest, 64) || !validHexID(request.anchorDigest, 64) || request.digest == request.anchorDigest {
			return request, errRelaySessionDenied
		}
		expected = []string{"digest", "anchorDigest", "signature"}
	case "issueDirectConsent":
		expected = []string{"requesterId", "requestId"}
		if seen["includeRouteExpiry"] {
			if !request.includeRouteExpiry {
				return request, errRelaySessionDenied
			}
			expected = append(expected, "includeRouteExpiry")
		}
	case "joinRouteCandidateConsent":
		if !validHexID(request.rendezvousID, 64) || !validHexID(request.peerProfileID, 64) ||
			!validHexID(request.peerDeviceID, 64) || request.expiresAtMS <= 0 || request.expiresAtMS > relayHostSafeInteger {
			return request, errRelaySessionDenied
		}
		expected = []string{"rendezvousId", "peerProfileId", "peerDeviceId", "expiresAtMs"}
	case "invalidateDirectConsent":
		expected = []string{"digest", "requestId"}
	case "prepareTemporaryOwnDeviceConsent":
		expected = []string{"peerDeviceId"}
	case "confirmTemporaryOwnDeviceConsent":
		expected = []string{"peerDeviceId", "digest", "signature"}
	case "revokeTemporaryOwnDeviceConsent":
		expected = []string{"peerDeviceId", "digest", "requestId"}
	case "requestSiblingConsent":
		if nullTargetField || !validHexID(request.anchorDigest, 64) || !validHexID(request.attemptID, 64) ||
			!validHexID(request.siblingDeviceID, 64) || request.replacesDigest != "" && !validHexID(request.replacesDigest, 64) {
			return request, errRelaySessionDenied
		}
		expected = []string{"anchorDigest", "attemptId", "siblingDeviceId", "replaceDigest"}
	case "requestAlternateConsent", "lookupAlternateConsentRequest":
		if nullTargetField || !validHexID(request.anchorDigest, 64) || !validHexID(request.attemptID, 64) ||
			!validHexID(request.siblingDeviceID, 64) {
			return request, errRelaySessionDenied
		}
		expected = []string{"anchorDigest", "attemptId", "siblingDeviceId"}
	case "listSiblingConsentRequests", "listAlternateConsentRequests":
	case "acceptSiblingConsent", "acceptAlternateConsent":
		if !validHexID(request.attemptID, 64) || !validHexID(request.ticket, 64) {
			return request, errRelaySessionDenied
		}
		expected = []string{"attemptId", "ticket"}
	default:
		return request, errRelaySessionDenied
	}
	if seen["routeRevision"] && (request.op == "submit" || request.op == "reserveAttachmentV2") {
		if request.routeRevision <= 0 || request.routeRevision > relayHostSafeInteger {
			return request, errRelaySessionDenied
		}
		expected = append(expected, "routeRevision")
	}
	if len(seen) != len(expected)+1 {
		return request, errRelaySessionDenied
	}
	for _, key := range expected {
		if !seen[key] {
			return request, errRelaySessionDenied
		}
	}
	return request, nil
}

func decodeRelayMailboxCiphertext(encoded string) ([]byte, error) {
	if len(encoded) > base64.StdEncoding.EncodedLen(relayMailboxCiphertextLimit) {
		return nil, errRelaySessionDenied
	}
	ciphertext, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(ciphertext) == 0 || len(ciphertext) > relayMailboxCiphertextLimit ||
		base64.StdEncoding.EncodeToString(ciphertext) != encoded {
		return nil, errRelaySessionDenied
	}
	return ciphertext, nil
}

func writeRelayMailboxHTTP(w http.ResponseWriter, status int, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	if _, err := w.Write(data); err != nil {
		return err
	}
	return http.NewResponseController(w).Flush()
}

func (handler *relayMailboxHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == relayTypingHTTPPath {
		if handler.typing == nil {
			http.NotFound(w, r)
			return
		}
		handler.typing.ServeHTTP(w, r)
		return
	}
	if r.URL.Path != relayMailboxHTTPPath || r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPut || r.Method == http.MethodPatch {
		handler.serveAttachmentUploadHTTP(w, r)
		return
	}

	controller := http.NewResponseController(w)
	ctx, cancel := context.WithTimeout(r.Context(), relayMailboxRequestTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if controller.SetWriteDeadline(deadline) != nil || controller.SetReadDeadline(deadline) != nil {
		panic(http.ErrAbortHandler)
	}
	defer func() {
		_ = controller.SetWriteDeadline(time.Time{})
		_ = controller.SetReadDeadline(time.Time{})
	}()

	// Require the HTTP/1.1 session used by the private Client transport and take
	// the TLS exporter from the actual request, never a client-supplied header.
	maxRequest := int64(relayMailboxRequestLimit)
	if handler.transferSlots != nil {
		maxRequest = relayAttachmentHTTPManifestLimit
	}
	if r.Method != http.MethodPost || !relayMailboxTLSRequest(r) ||
		r.Header.Get("Content-Type") != "application/json" || len(r.TransferEncoding) != 0 ||
		r.ContentLength <= 0 || r.ContentLength > maxRequest {
		w.Header().Set("Connection", "close")
		_ = writeRelayMailboxHTTP(w, http.StatusForbidden, map[string]string{"error": "denied"})
		return
	}

	select {
	case handler.slots <- struct{}{}:
		defer func() { <-handler.slots }()
	default:
		handler.mailbox.gate.recordOperation(relayOperationBusy, 1)
		w.Header().Set("Connection", "close")
		_ = writeRelayMailboxHTTP(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxRequest)
	request, parseErr := readRelayMailboxHTTPRequest(body)
	request.terminalOwnDeviceLookup = r.Close && (request.op == "lookupOwnDeviceSync" || request.op == "lookupOwnDeviceContent")
	if request.op != "submitWithAttachments" && r.ContentLength > relayMailboxRequestLimit {
		parseErr = errRelaySessionDenied
	}
	if request.op == "publishRoster" && r.ContentLength > relayRosterPublicationBodyLimit(len(request.rosterPublicationAncestors)) {
		parseErr = errRelaySessionDenied
	}
	headers := r.Header.Values("Authorization")
	binding, bindErr := relayTLSStateBinding(*r.TLS)
	written := false
	reply := func(value any) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if session, ok := value.(relayMailboxCredentialWithMaxAge); ok {
			if request.op != "finish" || session.maxAgeMS <= 0 {
				return errRelaySessionDenied
			}
			w.Header().Set(relayMailboxSessionMaxAgeHeader, strconv.FormatInt(session.maxAgeMS, 10))
			value = session.value
		}
		written = true
		if claim, ok := value.(relayConsentPreKeyReply); ok && request.op == "claimConsentPreKey" &&
			handler.temporaryEnrollment && handler.storageClass == "volatile" && claim.Proof == nil && claim.allocationExpired {
			w.Header().Set("PawTalk-Consent-PreKey-Expired", "1")
		}
		if request.op == "finish" {
			w.Header().Set("PawTalk-Relay-Session-Release", "1")
		}
		if _, own := value.(relayOwnDeviceCredentialReply); own {
			w.Header().Set("PawTalk-Own-Device-Sync", "1")
			if handler.mailbox.ownDeviceSyncPreKeyEnabled() {
				w.Header().Set("PawTalk-Own-Device-PreKey", "1")
			}
			return writeRelayMailboxHTTP(w, http.StatusOK, value)
		}
		if request.op == "finish" && handler.storageClass != "" {
			w.Header().Set(relayMailboxStorageHeader, handler.storageClass)
		}
		if request.op == "finish" && handler.mailbox.friendRequests != nil && handler.mailbox.signalPreKeys != nil {
			w.Header().Set("PawTalk-Friend-Roster-Chain", "1")
		}
		if request.op == "finish" && handler.mailbox.friendTargetHTTPEnabled() {
			w.Header().Set("PawTalk-Friend-Target", "1")
		}
		if request.op == "finish" && handler.mailbox.friendResolutionEnabled() {
			w.Header().Set("PawTalk-Friend-Resolution", "1")
		}
		if request.op == "finish" && handler.preacceptEventsHTTPEnabled() {
			w.Header().Set("PawTalk-Preaccept-Events", "1")
		}
		if request.op == "finish" && handler.preacceptControlHTTPEnabled() {
			w.Header().Set("PawTalk-Preaccept-Control", "1")
			if handler.mailbox.gate.authority.protocol >= 5 {
				w.Header().Set("PawTalk-Decision-Head", "1")
			}
		}
		if request.op == "finish" && handler.mailbox.directConsentHTTPEnabled() {
			w.Header().Set("PawTalk-Direct-Consent", "1")
			if handler.mailbox.maxTTL > 0 {
				w.Header().Set("PawTalk-Direct-Consent-TTL", "2")
			}
		}
		if request.op == "finish" && handler.mailbox.closureControlCapacity > 0 && handler.mailbox.closureControlCapacity <= 65536 {
			w.Header().Set("PawTalk-Closure-Control", "1")
		}
		if request.op == "finish" && handler.temporaryOwnDeviceConsents != nil && handler.temporaryEnrollment && handler.storageClass == "volatile" {
			w.Header().Set("PawTalk-Temporary-Own-Device-Consent", "1")
		}
		if request.op == "finish" && handler.mailbox.directConsentIssueHTTPEnabled() {
			w.Header().Set("PawTalk-Direct-Consent-Issue", "1")
			w.Header().Set("PawTalk-Direct-Consent-Refresh", "1")
			w.Header().Set("PawTalk-Direct-Consent-Refresh-Roster", "1")
			w.Header().Set("PawTalk-Direct-Consent-Refresh-Completion", "1")
		}
		if _, candidate := value.(relayCandidateConsentCredentialReply); candidate {
			w.Header().Set(relayCandidateConsentHeader, "1")
		}
		if request.op == "finish" && handler.mailbox.consentSignalIdentityHTTPEnabled() {
			w.Header().Set("PawTalk-Consent-Signal-Identity", "1")
		}
		if request.op == "finish" && handler.mailbox.friendDecisionHostObservationEnabled() {
			w.Header().Set("PawTalk-Friend-Decision-Host-Observe", "1")
		}
		if request.op == "finish" && handler.mailbox.friendEventFenceOutcomeHTTPEnabled() {
			w.Header().Set("PawTalk-Friend-Event-Fence-Outcome", "1")
		}
		if request.op == "finish" && handler.mailbox.gate != nil &&
			handler.mailbox.gate.authority.protocol == 7 && handler.mailbox.friendDecisionMutationAllowed() {
			w.Header().Set("PawTalk-Friend-Decision-V7-Transfer", "1")
		}
		if request.op == "finish" && handler.mailbox.gate != nil &&
			handler.mailbox.gate.authority.protocol == 8 && handler.mailbox.friendDecisionV7Qualified &&
			handler.mailbox.friendDecisionHostObservationEnabled() &&
			handler.mailbox.friendDecisionV7LeaseQuery != nil &&
			handler.mailbox.friendDecisionV7BrokerExchange != nil &&
			handler.mailbox.qualifiedOpaqueFriendCapacityBase() {
			w.Header().Set("PawTalk-Friend-Decision-V7-Holder-Lease", "1")
		}
		if request.op == "finish" && handler.mailbox.readReceiptCapabilityHTTPEnabled() {
			w.Header().Set("PawTalk-Read-Receipt-Capability", "1")
		}
		if request.op == "finish" && handler.mailbox.standbyCapabilityHTTPEnabled() {
			w.Header().Set("PawTalk-Standby-Capability", "1")
		}
		if request.op == "finish" && handler.attachmentResumeHTTPReady() && handler.mailbox.fileGalleryCapabilityHTTPEnabled() {
			w.Header().Set(relayFileGalleryCapabilityHeader, "1")
		}
		if request.op == "finish" && handler.attachmentResumeHTTPReady() && handler.mailbox.filePreviewCapabilityHTTPEnabled() {
			w.Header().Set(relayFilePreviewCapabilityHeader, "1")
		}
		if request.op == "finish" && handler.mailbox.consentPreKeyHTTPEnabled() {
			w.Header().Set("PawTalk-Consent-PreKey", "1")
			if handler.temporaryEnrollment && handler.storageClass == "volatile" && handler.mailbox.temporarySiblingStore() != nil {
				w.Header().Set("PawTalk-Temporary-Sibling-Reactivation", "1")
			}
		}
		if request.op == "finish" && handler.mailbox.consentReceiptHTTPEnabled() {
			w.Header().Set("PawTalk-Consent-Receipt", "1")
			if handler.temporaryEnrollment && handler.storageClass == "volatile" && handler.mailbox.temporarySiblingStore() != nil {
				w.Header().Set("PawTalk-Temporary-Sibling-Receipt", "1")
			}
			if handler.mailbox.directConsentIssueHTTPEnabled() {
				w.Header().Set("PawTalk-Refreshed-Consent-Receipt", "1")
			}
		}
		if request.op == "finish" && handler.mailbox.siblingConsentHTTPEnabled() {
			w.Header().Set("PawTalk-Sibling-Consent", "1")
			if handler.mailbox.temporarySiblingStore() != nil {
				w.Header().Set("PawTalk-Temporary-Sibling-Roster", "1")
			}
			w.Header().Set("PawTalk-Alternate-Consent", "1")
			w.Header().Set("PawTalk-Alternate-Consent-Lookup", "1")
			w.Header().Set("PawTalk-Alternate-Consent-Roster", "1")
		}
		if request.op == "finish" && handler.attachmentHTTPReady() {
			w.Header().Set("PawTalk-Attachments", "1")
			w.Header().Set("PawTalk-Attachment-References", "1")
			if handler.attachmentResumeHTTPReady() {
				w.Header().Set("PawTalk-Attachment-Resume", "1")
			}
		}
		return writeRelayMailboxHTTP(w, http.StatusOK, value)
	}
	if parseErr == nil && bindErr == nil {
		var err error
		ctx, err = handler.requestRate.admitIngress(ctx, request.op, r.RemoteAddr)
		if err == nil {
			switch request.op {
			case "fetchAttachment":
				err = handler.serveAttachmentDownloadHTTP(w, r, controller, request, binding, &written)
			case "attachmentUploadOffset", "finishAttachmentUpload":
				err = handler.serveAttachmentUploadStatusHTTP(w, r, ctx, controller, request, binding, &written)
			default:
				err = handler.handle(ctx, controller, request, headers, binding, reply)
			}
		}
		if err == nil {
			return
		}
		handler.mailbox.gate.recordOperationError(err, request.op == "begin" || request.op == "finish")
		if (errors.Is(err, errRelayIngressPaused) || errors.Is(err, errRelayClosureControlFull) || errors.Is(err, errRelayRequestRate) ||
			errors.Is(err, errRelayResourcePressure) || errors.Is(err, errRelaySessionCapacity)) &&
			!written && ctx.Err() == nil {
			if err := writeRelayMailboxHTTP(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"}); err != nil {
				panic(http.ErrAbortHandler)
			}
			return
		}
	}
	if written || ctx.Err() != nil {
		// An incomplete success frame may already contain protected data.
		// Close the connection instead of appending another response.
		panic(http.ErrAbortHandler)
	}
	if parseErr != nil {
		w.Header().Set("Connection", "close")
	}
	if err := writeRelayMailboxHTTP(w, http.StatusForbidden, map[string]string{"error": "denied"}); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func relayMailboxTLSRequest(r *http.Request) bool {
	return r.ProtoMajor == 1 && r.ProtoMinor == 1 && r.TLS != nil &&
		r.TLS.Version == tls.VersionTLS13 && len(r.Header.Values("Origin")) == 0
}

func relayMailboxBearer(authorization []string) (string, error) {
	if len(authorization) != 1 || !strings.HasPrefix(authorization[0], "Bearer "+relaySessionTokenPrefix) ||
		len(authorization[0]) != len("Bearer "+relaySessionTokenPrefix)+43 {
		return "", errRelaySessionDenied
	}
	return strings.TrimPrefix(authorization[0], "Bearer "), nil
}

func (handler *relayMailboxHTTPHandler) handle(ctx context.Context, controller *http.ResponseController,
	request relayMailboxHTTPRequest, authorization []string, binding [32]byte, reply func(any) error) error {
	mailbox := handler.mailbox
	if request.op == "getOwnRoster" {
		if len(authorization) != 0 {
			return errRelayRosterDenied
		}
		return mailbox.readOwnRosterHTTP(ctx, controller, request, binding, reply)
	}
	if request.op == "publishRoster" {
		if len(authorization) != 0 || mailbox.rosterPublisher == nil {
			return errRelayRosterDenied
		}
		proof, err := readRelayRosterPublicationProof(request.rosterPublicationProof)
		if err != nil {
			return err
		}
		ancestors := make([]relayRosterProof, len(request.rosterPublicationAncestors))
		for i, raw := range request.rosterPublicationAncestors {
			ancestors[i], err = readRelayRosterPublicationProof(raw)
			if err != nil {
				return err
			}
		}
		return mailbox.rosterPublisher.publish(ctx, binding, request.grantID, proof, ancestors, request.signature,
			func(handoff context.Context, result relayRosterPublicationResult) error {
				return relayMailboxHandoff(handoff, controller, func() error { return reply(result) })
			})
	}
	if request.op == "begin" || request.op == "finish" {
		if len(authorization) != 0 {
			return errRelaySessionDenied
		}
		if request.op == "begin" {
			challenge, err := mailbox.gate.beginDeviceSession(ctx, binding, relaySessionClaim{
				ProfileID: request.profileID, DeviceID: request.deviceID, RosterHead: request.rosterHead, Scopes: request.scopes,
			})
			if err != nil {
				return err
			}
			if err := reply(map[string]relayDeviceChallenge{"challenge": challenge}); err != nil {
				mailbox.gate.runtime.discardChallenge(challenge.Nonce)
				return err
			}
			return nil
		}
		credential, entry, err := mailbox.gate.finishDeviceSessionWithEntry(ctx, binding, request.nonce, request.signature)
		if err != nil {
			return err
		}
		var response any = map[string]string{"credential": credential}
		if mailbox.gate.runtime.ownDeviceCredential(credential, binding) {
			response = relayOwnDeviceCredentialReply{Credential: credential}
		} else if mailbox.candidateConsentEnabled() && entry.GrantID != "" &&
			entry.Claim.Scopes&relayDirectConsentSessionScopes == relayDirectConsentSessionScopes {
			response = relayCandidateConsentCredentialReply{Credential: credential}
		}
		if err := reply(relayMailboxCredentialWithMaxAge{value: response,
			maxAgeMS: entry.ExpiresMS - entry.IssuedMS}); err != nil {
			mailbox.gate.runtime.discardCredential(credential)
			return err
		}
		return nil
	}
	credential, err := relayMailboxBearer(authorization)
	if err != nil {
		return err
	}
	if request.op == "releaseSession" {
		// Release is valid only for the exact bearer on its issuing TLS
		// connection. A lost reply leaves the client safely closed; a repeat
		// receives denial rather than treating an unknown bearer as valid.
		if !mailbox.gate.runtime.releaseCredential(credential, binding) {
			return errRelaySessionDenied
		}
		return reply(map[string]bool{"released": true})
	}
	if strings.HasSuffix(request.op, "ClosureControl") {
		return mailbox.closureControlHTTP(ctx, controller, request, credential, binding, reply)
	}
	switch request.op {
	case "issueOpaqueFriendCapability":
		return mailbox.issueOpaqueFriendCapabilityHTTP(ctx, request, binding, credential, reply)
	case "issueOpaqueFriendControlCapability":
		return mailbox.issueOpaqueFriendControlCapabilityHTTP(ctx, request, binding, credential, reply)
	case "submitOpaqueFriendEvent", "pendingOpaqueFriendEvent", "fetchOpaqueFriendEvent", "ackOpaqueFriendEvent":
		return handler.handleOpaqueFriendEventHTTP(ctx, controller, request, binding, credential, reply)
	case "submitOpaqueFriendReceipt", "pendingOpaqueFriendReceipt", "fetchOpaqueFriendReceipt", "ackOpaqueFriendReceipt":
		return handler.handleOpaqueFriendReceiptHTTP(ctx, controller, request, binding, credential, reply)
	case "proveCommonCommunity":
		return mailbox.proveCommonCommunityHTTP(ctx, controller, request.commonCommunity, binding, credential, reply)
	case "proveCommonCommunityV3":
		return mailbox.proveCommonCommunityStoredHTTP(ctx, controller, request.commonCommunityStored, binding, credential, reply)
	case "recordSharedCommunityConsent":
		return mailbox.recordSharedCommunityConsentHTTP(ctx, controller, request.sharedCommunityConsent, binding, credential, reply)
	case "readSharedCommunityConsent":
		return mailbox.readSharedCommunityConsentHTTP(ctx, controller, request.sharedCommunityConsentQuery, binding, credential, reply)
	case "prepareTemporaryOwnDeviceConsent", "confirmTemporaryOwnDeviceConsent", "revokeTemporaryOwnDeviceConsent":
		return handler.handleTemporaryOwnDeviceConsentHTTP(ctx, request, binding, credential, reply)
	case "publishOwnDeviceSyncPreKey", "claimOwnDeviceSyncPreKey", "publishOwnDeviceContentPreKey", "claimOwnDeviceContentPreKey":
		return mailbox.handleOwnDeviceSyncPreKeyHTTP(ctx, controller, request, binding, credential, reply)
	case "lookupOwnDeviceSync", "publishOwnDeviceSyncIdentity", "lookupOwnDeviceContent", "publishOwnDeviceContentIdentity":
		return mailbox.handleOwnDeviceSyncAuthorityHTTP(ctx, controller, request, binding, credential, reply)
	case "submitOwnDeviceSync", "pendingOwnDeviceSync", "fetchOwnDeviceSync", "acknowledgeOwnDeviceSync",
		"submitOwnDeviceContent", "pendingOwnDeviceContent", "fetchOwnDeviceContent", "acknowledgeOwnDeviceContent":
		return handler.handleOwnDeviceSyncHTTP(ctx, controller, request, binding, credential, reply)
	}
	if request.op == "confirmDirectConsent" || request.op == "invalidateDirectConsent" {
		return mailbox.handleDirectConsentHTTP(ctx, request, binding, credential, reply)
	}
	if request.op == "lookupDirectConsent" || request.op == "lookupDirectConsentV2" {
		return mailbox.lookupDirectConsentHTTP(ctx, controller, request, binding, credential, reply,
			request.op == "lookupDirectConsentV2")
	}
	if request.op == "getConsentSignalIdentity" {
		return mailbox.consentSignalIdentityHTTP(ctx, controller, request, binding, credential, reply)
	}
	if (request.op == "publishFileGalleryCapability" || request.op == "getFileGalleryCapability") && !handler.attachmentResumeHTTPReady() {
		return errRelayDirectRouteDenied
	}
	if request.op == "publishReadReceiptCapability" || request.op == "publishStandbyCapability" || request.op == "publishFileGalleryCapability" {
		return mailbox.publishDeviceCapabilityHTTP(ctx, controller, request, binding, credential, reply)
	}
	if request.op == "getReadReceiptCapability" || request.op == "getStandbyCapability" || request.op == "getFileGalleryCapability" {
		return mailbox.getDeviceCapabilityHTTP(ctx, controller, request, binding, credential, reply)
	}
	if request.op == "publishFilePreviewCapability" || request.op == "getFilePreviewCapability" {
		if !handler.attachmentResumeHTTPReady() {
			return errRelayDirectRouteDenied
		}
		return mailbox.filePreviewCapabilityHTTP(ctx, controller, request, binding, credential, reply)
	}
	if request.op == "claimConsentPreKey" {
		return mailbox.claimConsentPreKey(ctx, request, binding, credential, func(handoff context.Context, result relayConsentPreKeyReply) error {
			return relayMailboxHandoff(handoff, controller, func() error { return reply(result) })
		})
	}
	if request.op == "publishConsentReceipt" || request.op == "getConsentReceipt" {
		return mailbox.consentReceiptHTTP(ctx, controller, request, binding, credential, reply)
	}
	if request.op == "getRefreshedConsentReceipt" {
		return mailbox.refreshedConsentReceiptHTTP(ctx, controller, request, binding, credential, reply)
	}
	if request.op == "issueDirectConsent" {
		return mailbox.issueDirectConsentHTTP(ctx, controller, request, binding, credential, reply)
	}
	if request.op == "joinRouteCandidateConsent" {
		return mailbox.joinCandidateConsentHTTP(ctx, controller, request, binding, credential, reply)
	}
	switch request.op {
	case "issueDirectConsentRefresh", "confirmDirectConsentRefresh":
		return mailbox.directConsentRefreshHTTP(ctx, controller, request, binding, credential, reply)
	case "getDirectConsentRefreshRoster":
		return mailbox.directConsentRefreshRosterHTTP(ctx, controller, request, binding, credential, reply)
	case "getAlternateConsentRoster":
		return mailbox.alternateConsentRosterHTTP(ctx, controller, request, binding, credential, reply)
	case "getTemporarySiblingConsentRoster":
		return mailbox.temporarySiblingRosterHTTP(ctx, controller, request, binding, credential, reply)
	case "getTemporarySiblingReactivationEligibility":
		return mailbox.temporarySiblingReactivationEligibilityHTTP(ctx, controller, request, binding, credential, reply)
	case "issueTemporarySiblingReactivation", "confirmTemporarySiblingReactivation":
		return mailbox.temporarySiblingReactivationHTTP(ctx, controller, request, binding, credential, reply)
	case "getDirectConsentRefreshCompletion":
		return mailbox.directConsentRefreshCompletionHTTP(ctx, controller, request, binding, credential, reply)
	case "confirmAlternateConsent":
		return mailbox.confirmAlternateConsentHTTP(ctx, request, binding, credential, reply)
	case "requestSiblingConsent", "listSiblingConsentRequests", "acceptSiblingConsent",
		"requestAlternateConsent", "listAlternateConsentRequests", "acceptAlternateConsent", "lookupAlternateConsentRequest":
		return mailbox.siblingConsentHTTP(ctx, controller, request, binding, credential, reply)
	}
	if request.op == "reserveAttachment" || request.op == "reserveAttachmentV2" {
		return handler.reserveAttachmentHTTP(ctx, request, binding, credential, reply)
	}
	if request.op == "fetchAttachmentReference" {
		return handler.fetchAttachmentReferenceHTTP(ctx, controller, request, binding, credential, reply)
	}
	scope := relayInboxScope(binding, credential)
	if request.op == "pending" {
		after, err := handler.inboxCursors.resolve(request.cursor, scope)
		if err != nil {
			return err
		}
		return mailbox.discover(ctx, binding, credential, after,
			replyMailboxPage[relaypolicy.DeviceEnvelopeKey, relayPendingEnvelope](&handler.inboxCursors, scope, controller, reply))
	}
	if request.op == "pendingFriend" {
		after, err := handler.friendCursors.resolve(request.cursor, scope)
		if err != nil {
			return err
		}
		return mailbox.discoverFriendRequests(ctx, binding, credential, after,
			replyMailboxPage[relaypolicy.FriendRequestInboxKey, relayPendingFriendRequest](&handler.friendCursors, scope, controller, reply))
	}
	if request.op == "getFriendTarget" {
		return mailbox.friendTarget(ctx, binding, credential, relayFriendTargetRequest{
			RecipientID: request.recipientID, RecipientDeviceID: request.recipientDeviceID,
			RequestID: request.requestID, FriendCode: request.friendCode,
			KnownRevision: request.knownRevision, KnownHead: request.knownHead,
		}, func(handoff context.Context, target relayFriendTargetReply) error {
			return relayMailboxHandoff(handoff, controller, func() error { return reply(target) })
		})
	}
	if request.op == "claimPreKey" {
		return mailbox.claimSignalPreKey(ctx, binding, credential, relaySignalPreKeyRequest{
			RecipientID: request.recipientID, RecipientDeviceID: request.recipientDeviceID,
			RequestID: request.requestID, FriendCode: request.friendCode,
		}, func(handoff context.Context, proof *relaySignalPreKeyProof) error {
			return relayMailboxHandoff(handoff, controller, func() error {
				return reply(struct {
					Proof *relaySignalPreKeyProof `json:"proof"`
				}{Proof: proof})
			})
		})
	}
	if request.op == "publishPreKey" {
		proof, err := readRelaySignalPreKeyProof(request.preKeyProof)
		if err != nil {
			return err
		}
		return mailbox.publishSignalPreKey(ctx, binding, credential, proof, func(handoff context.Context) error {
			return relayMailboxHandoff(handoff, controller, func() error { return reply(map[string]bool{"ok": true}) })
		})
	}
	if request.op == "publishIdentity" {
		if err := mailbox.publishSignalIdentity(ctx, binding, credential, request.rosterHead, request.signalPublicKey, request.signature); err != nil {
			return err
		}
		return reply(map[string]bool{"ok": true})
	}
	if request.op == "issueFriendCode" {
		return mailbox.issueFriendCode(ctx, binding, credential, request.codeID,
			func(handoff context.Context, issued relayIssuedFriendCode) error {
				return relayMailboxHandoff(handoff, controller, func() error { return reply(issued) })
			})
	}
	if request.op == "revokeFriendCode" {
		return mailbox.revokeFriendCode(ctx, binding, credential, request.codeID, func(handoff context.Context) error {
			return relayMailboxHandoff(handoff, controller, func() error { return reply(map[string]bool{"ok": true}) })
		})
	}
	if request.op == "submitFriend" || request.op == "submitDeviceFriend" {
		if (request.op == "submitDeviceFriend" && !validHexID(request.recipientDeviceID, 64)) ||
			mailbox.friendRequests == nil || !validHexID(request.recipientID, 64) || !validHexID(request.requestID, 64) ||
			request.expiresAtMS <= 0 || len(request.friendCode) != base64.RawURLEncoding.EncodedLen(32) {
			return errRelaySessionDenied
		}
		ciphertext, err := decodeRelayMailboxCiphertext(request.ciphertext)
		if err != nil {
			return err
		}
		accepted, err := mailbox.submitFriendRequest(ctx, binding, credential, relayFriendRequestSubmission{
			RecipientID: request.recipientID, RecipientDeviceID: request.recipientDeviceID,
			RequestID: request.requestID, FriendCode: request.friendCode,
			RosterHead: request.rosterHead, SignalPublicKey: request.signalPublicKey, Signature: request.signature,
			RequestCommitment: request.requestCommitmentRaw,
			ExpiresAt:         time.UnixMilli(request.expiresAtMS), Ciphertext: ciphertext,
		})
		if err != nil {
			return err
		}
		return reply(struct {
			Sequence    string `json:"sequence"`
			ExpiresAtMS int64  `json:"expiresAtMs"`
		}{Sequence: strconv.FormatUint(accepted.Sequence, 10), ExpiresAtMS: accepted.ExpiresAt.UnixMilli()})
	}
	if request.op == "confirmFriendDecisionGenesis" {
		if err := mailbox.confirmFriendDecisionGenesis(ctx, binding, credential,
			request.requesterID, request.requestID, request.decisionGenesisRaw); err != nil {
			return err
		}
		return reply(map[string]bool{"ok": true})
	}
	if request.op == "observeFriendDecisionHost" {
		return mailbox.observeFriendDecisionHost(ctx, binding, credential,
			request.requesterID, request.requestID, request.digest, request.clientNonce,
			func(handoff context.Context, artifact relayFriendDecisionHostAttestation) error {
				return relayMailboxHandoff(handoff, controller, func() error {
					return reply(struct {
						HostAttestation relayFriendDecisionHostAttestation `json:"hostAttestation"`
					}{artifact})
				})
			})
	}
	if request.op == "observeFriendEventFenceOutcomeV7" {
		return mailbox.observeFriendEventFenceOutcomeHTTP(ctx, binding, credential,
			request.requesterID, request.requestID, request.eventDigest, request.clientNonce,
			func(handoff context.Context, outcome friendEventFenceOutcome) error {
				return relayMailboxHandoff(handoff, controller, func() error {
					return reply(struct {
						Outcome friendEventFenceOutcome `json:"outcome"`
					}{outcome})
				})
			})
	}
	if request.op == "beginFriendDecisionTransfer" {
		if err := mailbox.beginFriendDecisionTransfer(ctx, binding, credential,
			request.requesterID, request.requestID, request.decisionTransferRaw); err != nil {
			return err
		}
		return reply(map[string]bool{"ok": true})
	}
	if request.op == "beginFriendDecisionTransferV7" {
		if err := mailbox.beginFriendDecisionTransferV7(ctx, binding, credential,
			request.requesterID, request.requestID, request.decisionGenesisRaw, request.decisionTransferRaw); err != nil {
			return err
		}
		return reply(map[string]bool{"ok": true})
	}
	if request.op == "ackFriendDecisionTransferV7" {
		if err := mailbox.acknowledgeFriendDecisionTransferV7(ctx, binding, credential,
			request.requesterID, request.requestID, request.decisionGenesisRaw,
			request.decisionTransferRaw, request.decisionAckRaw); err != nil {
			return err
		}
		return reply(map[string]bool{"ok": true})
	}
	if request.op == "confirmFriendDecisionTransferV7" {
		if err := mailbox.confirmFriendDecisionTransferV7(ctx, binding, credential,
			request.requesterID, request.requestID, request.decisionGenesisRaw,
			request.decisionTransferRaw, request.decisionAckRaw,
			request.decisionConfirmationRaw); err != nil {
			return err
		}
		return reply(map[string]bool{"ok": true})
	}
	if request.op == "ackFriendDecisionTransfer" {
		if err := mailbox.acknowledgeFriendDecisionTransfer(ctx, binding, credential,
			request.requesterID, request.requestID, request.decisionTransferRaw, request.decisionAckRaw); err != nil {
			return err
		}
		return reply(map[string]bool{"ok": true})
	}
	if request.op == "claimFriendDecisionSuccessorPreKey" {
		return mailbox.claimFriendDecisionSuccessorPreKey(ctx, binding, credential,
			request.requesterID, request.requestID, request.decisionTransferRaw, request.decisionAckRaw,
			func(handoff context.Context, proof relaySignalPreKeyProof) error {
				return relayMailboxHandoff(handoff, controller, func() error {
					return reply(struct {
						Proof relaySignalPreKeyProof `json:"proof"`
					}{Proof: proof})
				})
			})
	}
	if request.op == "claimFriendDecisionSuccessorPreKeyV7" {
		return mailbox.claimFriendDecisionSuccessorPreKeyV7(ctx, binding, credential,
			request.requesterID, request.requestID, request.decisionGenesisRaw,
			request.decisionTransferRaw, request.decisionAckRaw,
			func(handoff context.Context, proof relaySignalPreKeyProof) error {
				return relayMailboxHandoff(handoff, controller, func() error {
					return reply(struct {
						Proof relaySignalPreKeyProof `json:"proof"`
					}{Proof: proof})
				})
			})
	}
	if request.op == "issueFriendDecisionSuccessorControl" {
		expiry, err := mailbox.issueFriendDecisionSuccessorControl(ctx, binding, credential,
			request.requesterID, request.requestID, request.opaqueBearer,
			request.decisionTransferRaw, request.decisionAckRaw, time.UnixMilli(request.expiresAtMS))
		if err != nil {
			return err
		}
		return reply(struct {
			ExpiresAtMS int64 `json:"expiresAtMs"`
		}{ExpiresAtMS: expiry.UnixMilli()})
	}
	if request.op == "issueFriendDecisionSuccessorControlV7" {
		expiry, err := mailbox.issueFriendDecisionSuccessorControlV7(ctx, binding, credential,
			request.requesterID, request.requestID, request.opaqueBearer,
			request.decisionGenesisRaw, request.decisionTransferRaw, request.decisionAckRaw,
			time.UnixMilli(request.expiresAtMS))
		if err != nil {
			return err
		}
		return reply(struct {
			ExpiresAtMS int64 `json:"expiresAtMs"`
		}{ExpiresAtMS: expiry.UnixMilli()})
	}
	if request.op == "issueFriendDecisionV7HolderCapabilities" {
		leases, err := mailbox.issueFriendDecisionV7HolderCapabilities(ctx, binding, credential,
			request.requesterID, request.requestID, request.digest,
			request.decisionGenesisRaw, request.holderCapabilities, time.UnixMilli(request.expiresAtMS))
		if err != nil {
			return err
		}
		return reply(struct {
			Leases []relayFriendDecisionV7HolderLease `json:"leases"`
		}{Leases: leases})
	}
	if request.op == "confirmFriendDecisionTransfer" {
		if err := mailbox.confirmFriendDecisionTransfer(ctx, binding, credential,
			request.requesterID, request.requestID, request.decisionTransferRaw,
			request.decisionAckRaw, request.decisionConfirmationRaw); err != nil {
			return err
		}
		return reply(map[string]bool{"ok": true})
	}
	if request.op == "acknowledgeFriend" {
		if !validHexID(request.digest, 64) {
			return errRelaySessionDenied
		}
		var digest [32]byte
		if _, err := hex.Decode(digest[:], []byte(request.digest)); err != nil {
			return errRelaySessionDenied
		}
		return mailbox.acknowledgeFriendRequest(ctx, binding, credential, request.senderID, request.requestID, digest,
			func(handoff context.Context) error {
				return relayMailboxHandoff(handoff, controller, func() error { return reply(map[string]bool{"ok": true}) })
			})
	}
	if request.op == "submitFriendResolution" {
		ciphertext, err := decodeRelayMailboxCiphertext(request.ciphertext)
		if err != nil {
			return err
		}
		key := relaypolicy.FriendRequestInboxKey{RequesterID: request.requesterID, RequestID: request.requestID}
		accepted, err := mailbox.submitFriendResolution(ctx, binding, credential, key, time.UnixMilli(request.expiresAtMS), ciphertext)
		if err != nil {
			return err
		}
		return reply(struct {
			Sequence    string `json:"sequence"`
			ExpiresAtMS int64  `json:"expiresAtMs"`
		}{Sequence: strconv.FormatUint(accepted.Sequence, 10), ExpiresAtMS: accepted.ExpiresAt.UnixMilli()})
	}
	if request.op == "fetchFriendResolution" {
		return mailbox.fetchFriendResolution(ctx, binding, credential, request.requestID,
			func(handoff context.Context, ciphertext []byte, expires time.Time) error {
				if len(ciphertext) == 0 || len(ciphertext) > relayMailboxCiphertextLimit {
					return errRelaySessionDenied
				}
				return relayMailboxHandoff(handoff, controller, func() error {
					return reply(relayMailboxCiphertextReply{Ciphertext: ciphertext, ExpiresAtMS: expires.UnixMilli()})
				})
			})
	}
	if request.op == "acknowledgeFriendResolution" {
		if !validHexID(request.digest, 64) {
			return errRelaySessionDenied
		}
		var digest [32]byte
		if _, err := hex.Decode(digest[:], []byte(request.digest)); err != nil {
			return errRelaySessionDenied
		}
		return mailbox.acknowledgeFriendResolution(ctx, binding, credential, request.requestID, digest,
			func(handoff context.Context) error {
				return relayMailboxHandoff(handoff, controller, func() error { return reply(map[string]bool{"ok": true}) })
			})
	}
	if request.op == "getFriendIdentity" || request.op == "getFriendRosterChain" {
		var chain *relayFriendRosterChainRequest
		if request.op == "getFriendRosterChain" {
			chain = &relayFriendRosterChainRequest{KnownRevision: request.knownRevision, KnownHead: request.knownHead, RosterHead: request.rosterHead}
		}
		return mailbox.friendRequestSender(ctx, binding, credential, request.senderID, request.requestID, chain,
			func(handoff context.Context, sender relayFriendRequestSenderProof) error {
				return relayMailboxHandoff(handoff, controller, func() error {
					if chain != nil {
						return reply(relayFriendRosterChainReply{Chain: sender.Chain})
					}
					return reply(sender)
				})
			})
	}
	if request.op == "fetchFriend" {
		if mailbox.friendRequests == nil || !validHexID(request.senderID, 64) || !validHexID(request.requestID, 64) {
			return errRelaySessionDenied
		}
		return mailbox.gate.dispatchBoundFriendRequest(ctx, mailbox.broker, binding, credential, request.senderID, request.requestID,
			mailbox.signalPreKeys != nil, func(handoff context.Context, ciphertext []byte, expires time.Time) error {
				if len(ciphertext) == 0 || len(ciphertext) > relayMailboxCiphertextLimit {
					return errRelaySessionDenied
				}
				return relayMailboxHandoff(handoff, controller, func() error {
					return reply(relayMailboxCiphertextReply{Ciphertext: ciphertext, ExpiresAtMS: expires.UnixMilli()})
				})
			})
	}
	if !validHexID(request.envelopeID, 64) {
		return errRelaySessionDenied
	}
	if request.op == "submit" || request.op == "submitWithAttachments" {
		if !validHexID(request.recipientID, 64) || !validHexID(request.recipientDeviceID, 64) || request.expiresAtMS <= 0 {
			return errRelaySessionDenied
		}
		bytes, err := decodeRelayMailboxCiphertext(request.ciphertext)
		if err != nil {
			return err
		}
		var ids [][32]byte
		if request.op == "submitWithAttachments" {
			if !handler.attachmentHTTPReady() {
				return relaypolicy.ErrAttachmentUnavailable
			}
			ids, err = decodeHTTPAttachmentIDs(request.attachmentIDs)
			if err != nil {
				return err
			}
		}
		sequence, err := mailbox.submit(ctx, binding, credential, relayDeviceSubmission{
			RecipientID: request.recipientID, RecipientDeviceID: request.recipientDeviceID, EnvelopeID: request.envelopeID,
			ExpiresAt: time.UnixMilli(request.expiresAtMS), Ciphertext: bytes, AttachmentIDs: ids, RouteRevision: request.routeRevision,
		})
		if err != nil {
			return err
		}
		return reply(map[string]string{"sequence": strconv.FormatUint(sequence, 10)})
	}
	if !validHexID(request.senderID, 64) || !validHexID(request.senderDeviceID, 64) {
		return errRelaySessionDenied
	}
	key := relaypolicy.DeviceEnvelopeKey{
		SenderID: request.senderID, SenderDeviceID: request.senderDeviceID, EnvelopeID: request.envelopeID,
	}
	if request.op == "getIdentity" {
		return mailbox.dispatchSignalIdentity(ctx, binding, credential, key,
			func(handoff context.Context, proof relaySignalIdentityProof) error {
				return relayMailboxHandoff(handoff, controller, func() error {
					return reply(map[string]relaySignalIdentityProof{"proof": proof})
				})
			})
	}
	if request.op == "acknowledge" {
		if !validHexID(request.digest, 64) {
			return errRelaySessionDenied
		}
		var digest [32]byte
		if _, err := hex.Decode(digest[:], []byte(request.digest)); err != nil {
			return errRelaySessionDenied
		}
		if err := mailbox.acknowledge(ctx, binding, credential, key, digest); err != nil {
			return err
		}
		return reply(map[string]bool{"ok": true})
	}
	return mailbox.dispatch(ctx, binding, credential, key, func(handoff context.Context, ciphertext []byte, expires time.Time) error {
		return relayMailboxHandoff(handoff, controller, func() error {
			return reply(relayMailboxCiphertextReply{Ciphertext: ciphertext, ExpiresAtMS: expires.UnixMilli()})
		})
	})
}

func replyMailboxPage[K comparable, T any](cursors *relayInboxCursors[K], scope relayInboxCursorScope,
	controller *http.ResponseController, reply func(any) error) func(context.Context, []T, *K) error {
	return func(handoff context.Context, items []T, next *K) error {
		var cursor *string
		if next != nil {
			token, err := cursors.issue(scope, *next)
			if err != nil {
				return err
			}
			cursor = &token
		}
		return relayMailboxHandoff(handoff, controller, func() error {
			return reply(struct {
				Items      []T     `json:"items"`
				NextCursor *string `json:"nextCursor"`
			}{Items: items, NextCursor: cursor})
		})
	}
}

func relayMailboxHandoff(handoff context.Context, controller *http.ResponseController, write func() error) error {
	deadline, _ := handoff.Deadline()
	if err := controller.SetWriteDeadline(deadline); err != nil {
		return err
	}
	if err := handoff.Err(); err != nil {
		return err
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(handoff, func() {
		_ = controller.SetWriteDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if !stop() {
			<-interrupted
		}
	}()
	return write()
}
