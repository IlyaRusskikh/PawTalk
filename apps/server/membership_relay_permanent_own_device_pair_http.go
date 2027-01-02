package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"pawtalk/server/internal/relaypolicy"
)

const (
	relayOperatorOwnDevicePairIssuePath     = "/api/v3/relay/operator/own-device-pairs/issue"
	relayOperatorOwnDevicePairRevokePath    = "/api/v3/relay/operator/own-device-pairs/revoke"
	relayOperatorOwnDeviceContentIssuePath  = "/api/v3/relay/operator/own-device-content-pairs/issue"
	relayOperatorOwnDeviceContentRevokePath = "/api/v3/relay/operator/own-device-content-pairs/revoke"
)

type relayPermanentOwnDevicePairRequest struct {
	serverID, operation, signature string
	actor                          relaypolicy.RelayOperatorBinding
	head                           relayHostAuthorityHead
	untilMS                        int64
	revoke                         bool
	content                        bool
	terms                          relayPermanentOwnDeviceTerms
	approvalDigest                 string
	confirmations                  [2]string
}

func (request relayPermanentOwnDevicePairRequest) frame() ([]byte, error) {
	pair := request.terms.pair
	actor := request.actor
	if !validHexID(request.serverID, 32) || !validHexID(actor.CutoverDigest, 64) ||
		!validHexID(actor.OriginalProfileID, 64) || !validHexID(actor.EffectiveProfileID, 64) ||
		!validHexID(actor.DeviceID, 64) || !validHexID(actor.Room.RelayID, 64) || !validHexID(actor.Room.GenerationID, 64) ||
		!request.head.valid() || !validHexID(request.operation, 64) || request.operation == request.head.Operation ||
		request.untilMS <= 0 || request.untilMS > relayHostSafeInteger || !pair.valid() ||
		!validPermanentOwnDeviceRevisions(request.terms.revisions) || !validHexID(request.approvalDigest, 64) {
		return nil, errRelayHostObservationDenied
	}
	domain := "pawtalk-protected-relay-own-device-pair-issue-v1"
	if request.revoke {
		domain = "pawtalk-protected-relay-own-device-pair-revoke-v1"
	}
	if request.content {
		domain = "pawtalk-protected-relay-own-device-content-pair-issue-v1"
		if request.revoke {
			domain = "pawtalk-protected-relay-own-device-content-pair-revoke-v1"
		}
	}
	return signatureFrame(domain, request.serverID, actor.CutoverDigest, actor.Room.RelayID, actor.Room.GenerationID,
		actor.OriginalProfileID, actor.EffectiveProfileID, actor.DeviceID, strconv.FormatInt(request.head.Revision, 10),
		request.head.Operation, request.head.Digest, request.operation, pair.profile, pair.devices[0], pair.devices[1],
		strconv.FormatInt(request.terms.revisions[0], 10), strconv.FormatInt(request.terms.revisions[1], 10),
		request.approvalDigest, strconv.FormatInt(request.untilMS, 10))
}

type relayPermanentOwnDevicePairReply struct {
	Head           relayHostAuthorityHead `json:"head"`
	ApprovalDigest string                 `json:"approvalDigest"`
	Revisions      [2]int64               `json:"revisions"`
	ExpiresAtMS    int64                  `json:"expiresAtMs"`
	Revoked        bool                   `json:"revoked"`
}

func permanentOwnDevicePairReply(head relayHostAuthorityHead, approval relayPermanentOwnDeviceApproval) relayPermanentOwnDevicePairReply {
	return relayPermanentOwnDevicePairReply{Head: head, ApprovalDigest: approval.digest, Revisions: approval.revisions,
		ExpiresAtMS: approval.expiresMS, Revoked: approval.revokeOperation != ""}
}

func (gate *relayAuthorityGate) permanentOwnDevicePairAvailable() bool {
	return gate != nil && gate.runtime != nil && gate.runtime.store != nil && gate.runtime.ownDeviceSync &&
		gate.runtime.store.temporaryRelayActivation == nil && gate.operatorAccess != nil && gate.transition != nil && gate.clock != nil
}

func (handler *protectedRelayOperatorHTTP) mutatePermanentOwnDevicePair(r *http.Request, revoke, content bool) (relayPermanentOwnDevicePairReply, error) {
	request := relayPermanentOwnDevicePairRequest{revoke: revoke, content: content}
	terms, actor := &request.terms, &request.actor
	var body io.Reader = r.Body
	if content && !revoke {
		// Discriminate the v2 field set, then let the strict decoder reject
		// duplicates, absent fields and every unknown field.
		encoded, err := io.ReadAll(io.LimitReader(r.Body, 2049))
		if err != nil || len(encoded) > 2048 {
			return relayPermanentOwnDevicePairReply{}, memberError(http.StatusBadRequest, "INVALID_JSON")
		}
		var discriminator struct {
			Category string `json:"category"`
		}
		if json.Unmarshal(encoded, &discriminator) != nil {
			return relayPermanentOwnDevicePairReply{}, memberError(http.StatusBadRequest, "INVALID_JSON")
		}
		terms.category = discriminator.Category
		body = bytes.NewReader(encoded)
	}
	var revisions [2]*int64
	fields := map[string]any{
		"serverId": &request.serverID, "cutoverDigest": &actor.CutoverDigest,
		"relayId": &actor.Room.RelayID, "generationId": &actor.Room.GenerationID,
		"originalProfileId": &actor.OriginalProfileID, "effectiveProfileId": &actor.EffectiveProfileID, "deviceId": &actor.DeviceID,
		"headRevision": &request.head.Revision, "headOperation": &request.head.Operation, "headDigest": &request.head.Digest,
		"operationId": &request.operation, "validUntilMs": &request.untilMS, "signature": &request.signature,
		"profileId": &terms.pair.profile, "firstDeviceId": &terms.pair.devices[0], "secondDeviceId": &terms.pair.devices[1],
		"firstRevision": &revisions[0], "secondRevision": &revisions[1],
	}
	if revoke {
		fields["approvalDigest"] = &request.approvalDigest
	} else {
		fields["category"], fields["rosterHead"], fields["nonce"] =
			&terms.category, &terms.rosterHead, &terms.nonce
		if content && terms.category == relayOwnDeviceContentPurposeV2 {
			fields["firstGrantId"], fields["secondGrantId"] = &terms.grants[0], &terms.grants[1]
		} else {
			fields["grantId"] = &terms.grant
		}
		fields["expiresAtMs"], fields["confirmUntilMs"] = &terms.expiresMS, &terms.confirmUntilMS
		fields["firstConfirmation"], fields["secondConfirmation"] = &request.confirmations[0], &request.confirmations[1]
	}
	if err := decodeRelayEnrollmentObject(body, fields); err != nil {
		return relayPermanentOwnDevicePairReply{}, err
	}
	if revisions[0] == nil || revisions[1] == nil {
		return relayPermanentOwnDevicePairReply{}, memberError(http.StatusBadRequest, "INVALID_JSON")
	}
	terms.revisions = [2]int64{*revisions[0], *revisions[1]}
	if !revoke && (content != (terms.category == relayOwnDeviceContentPurpose ||
		terms.category == relayOwnDeviceContentPurposeV2) ||
		!content && terms.category != relayPermanentOwnDevicePairCategory) {
		return relayPermanentOwnDevicePairReply{}, errRelayDirectRouteDenied
	}
	if !revoke {
		var err error
		request.approvalDigest, err = terms.digest(actor.Room)
		if err != nil {
			return relayPermanentOwnDevicePairReply{}, err
		}
	}
	frame, err := request.frame()
	signature, signatureErr := decodeFixed(request.signature, ed25519.SignatureSize)
	if err != nil || signatureErr != nil {
		return relayPermanentOwnDevicePairReply{}, errRelayHostObservationDenied
	}
	gate := handler.gate
	bearer := memberBearer(r)
	authorize := func(ctx context.Context, tx *sql.Tx) error {
		binding, _, err := gate.RequireRelayOperator(ctx, tx, bearer, relayOperatorMutationScopes)
		now := gate.clock().UnixMilli()
		if err != nil || binding != *actor || request.serverID != handler.community.serverID ||
			now >= request.untilMS || request.untilMS-now > relayOperatorIntentTTL.Milliseconds() {
			return errRelayHostObservationDenied
		}
		serverID, key, err := protectedSigner(ctx, tx, binding.DeviceID)
		if err != nil || serverID != request.serverID || !ed25519.Verify(key, frame, signature) {
			return errRelayHostObservationDenied
		}
		return nil
	}
	reply, err := gate.changeRelayPermanentOwnDevicePair(r.Context(), request, authorize)
	switch {
	case errors.Is(err, errRelayOperatorHeadChanged):
		return reply, memberError(http.StatusConflict, "RELAY_OPERATOR_HEAD_CHANGED")
	case errors.Is(err, errRelayPermanentOwnDevicePairChanged), errors.Is(err, errRelayOwnDeviceContentPairChanged):
		return reply, memberError(http.StatusConflict, "RELAY_OWN_DEVICE_PAIR_CHANGED")
	case errors.Is(err, errRelayIngressPaused), errors.Is(err, errRelayResourcePressure):
		return reply, memberError(http.StatusServiceUnavailable, "RELAY_UNAVAILABLE")
	default:
		return reply, err
	}
}

func (gate *relayAuthorityGate) changeRelayPermanentOwnDevicePair(ctx context.Context, request relayPermanentOwnDevicePairRequest,
	authorize relayAuthorityMutation) (relayPermanentOwnDevicePairReply, error) {
	scope := request.actor.Room
	empty := relayPermanentOwnDevicePairReply{}
	if !gate.permanentOwnDevicePairAvailable() || request.content && !gate.runtime.ownDeviceContent ||
		gate.authority.scope != scope || authorize == nil {
		return empty, errRelayHostObservationDenied
	}
	if _, err := request.frame(); err != nil {
		return empty, err
	}
	if !request.revoke {
		digest, err := request.terms.digest(scope)
		if err != nil || digest != request.approvalDigest {
			return empty, errRelayDirectRouteDenied
		}
	}
	if err := gate.authorityTransaction(ctx, authorize); err != nil {
		return empty, err
	}
	fence := gate.runtime.store.relayEffectFence()
	if !fence.TryLock() {
		return empty, errRelayHostObservationDenied
	}
	held, observation, release, err := gate.holdCurrentFenced(ctx, fence.Unlock)
	if err != nil {
		return empty, err
	}
	defer release()

	var result relayPermanentOwnDeviceApproval
	var replay bool
	err = gate.authorityTransaction(held, func(ctx context.Context, tx *sql.Tx) error {
		if err := gate.authority.verifyHost(ctx, tx, gate.runtime, gate.project, observation); err != nil {
			return err
		}
		if err := authorize(ctx, tx); err != nil {
			return err
		}
		present, err := relayPermanentOwnDevicePairTablePresent(ctx, tx)
		if request.content {
			present, err = relayStrictRouteTablePresent(ctx, tx, relayOwnDeviceContentPermissionTable)
		}
		if err != nil {
			return err
		}
		if !present {
			if request.content {
				return errRelayOwnDeviceContentPairChanged
			}
			return nil // Legacy pair table is created by the first protected issue.
		}
		if request.content {
			var contentPair relayOwnDeviceContentPair
			contentPair, err = readRelayOwnDeviceContentPair(ctx, tx, scope, request.terms.pair)
			if err == nil {
				result = relayPermanentOwnDeviceApproval{digest: contentPair.digest, issueOperation: contentPair.issueOperation,
					revokeOperation: contentPair.revokeOperation,
					revisions:       [2]int64{contentPair.permissions[0].Revision, contentPair.permissions[1].Revision},
					rosterHead:      contentPair.permissions[0].RosterHead, grant: contentPair.permissions[0].GrantID,
					grants:    [2]string{contentPair.permissions[0].GrantID, contentPair.permissions[1].GrantID},
					expiresMS: contentPair.permissions[0].ExpiresMS}
			}
		} else {
			result, err = readRelayPermanentOwnDeviceApproval(ctx, tx, scope, request.terms.pair)
		}
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		operation := result.issueOperation
		if request.revoke {
			operation = result.revokeOperation
		}
		if operation != request.operation {
			return nil
		}
		expected := [2]int64{request.terms.revisions[0] + 1, request.terms.revisions[1] + 1}
		if result.digest != request.approvalDigest || result.revisions != expected ||
			request.revoke != (result.revokeOperation != "") {
			return errRelayPermanentOwnDevicePairChanged
		}
		if !request.content {
			if err := result.checkDirections(ctx, tx, scope, request.terms.pair); err != nil {
				return err
			}
		} else {
			pair, pairErr := readRelayOwnDeviceContentPair(ctx, tx, scope, request.terms.pair)
			if pairErr != nil || pair.digest != result.digest {
				return errRelayOwnDeviceContentPairChanged
			}
		}
		if !request.revoke {
			permission := result.permission(request.terms.pair, 0)
			permission.Content = request.content
			if request.content {
				if err := requireRelayPermanentOwnDeviceContentPair(ctx, tx, scope, permission, gate.clock()); err != nil {
					return err
				}
			} else {
				if _, err := relayOwnDeviceRoster(ctx, tx, scope, permission, gate.clock()); err != nil {
					return err
				}
			}
		}
		replay = true
		return nil
	})
	if err != nil {
		return empty, err
	}
	if replay {
		return permanentOwnDevicePairReply(observation.head, result), nil
	}
	if request.head != observation.head {
		return empty, errRelayOperatorHeadChanged
	}
	if !request.revoke {
		if gate.pausedIngress != nil {
			return empty, errRelayIngressPaused
		}
		if gate.resourcePressure.constrained(gate.clock()) {
			return empty, errRelayResourcePressure
		}
	}
	head, err := gate.changeObserved(held, observation, request.operation, func(ctx context.Context, tx *sql.Tx) error {
		tables := []string{relayOwnDevicePermissionTable, relayPermanentOwnDevicePairTable, "relay_server_authority"}
		if request.content {
			tables = []string{relayOwnDeviceContentPermissionTable, "relay_server_authority"}
		}
		if err := verifyRelayWriteBoundary(ctx, tx, tables, true); err != nil {
			return err
		}
		if err := authorize(ctx, tx); err != nil {
			return err
		}
		var mutationErr error
		if request.content && request.revoke {
			result, mutationErr = revokeRelayOwnDeviceContentPair(ctx, tx, scope, request.terms.pair,
				request.terms.revisions, request.approvalDigest, request.operation, gate.clock())
		} else if request.content {
			result, mutationErr = issueRelayOwnDeviceContentPair(ctx, tx, scope, gate.clock(),
				request.terms, request.confirmations, request.operation)
		} else if request.revoke {
			result, mutationErr = revokeRelayPermanentOwnDevicePair(ctx, tx, scope, gate.clock(), request.terms.pair,
				request.terms.revisions, request.approvalDigest, request.operation)
		} else {
			result, mutationErr = issueRelayPermanentOwnDevicePair(ctx, tx, scope, gate.clock(),
				request.terms, request.confirmations, request.operation)
		}
		return mutationErr
	})
	if err != nil {
		return empty, err
	}
	return permanentOwnDevicePairReply(head, result), nil
}
