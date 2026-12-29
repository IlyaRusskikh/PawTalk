package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"

	"pawtalk/server/internal/access"
)

type protectedDepartureRelayKey struct{}

type protectedDepartureRelay struct {
	gate     *relayAuthorityGate
	operator *protectedRelayOperatorHTTP
}

func (p *protectedRuntime) commitProtectedDeparture(ctx context.Context, actor access.Principal,
	intent access.PolicyDraft, resolve access.ResolveSession, offerBearer string) (string, error) {
	fence := p.store.relayEffectFence()
	fence.Lock()
	defer fence.Unlock()

	writer := p.store.protectedRelayPolicyWriter()
	stamp := p.store.now()
	relay, _ := ctx.Value(protectedDepartureRelayKey{}).(protectedDepartureRelay)
	gate := relay.gate
	var capture func(context.Context, *sql.Tx, []string)
	var candidate relayModerationOffer
	if relay.operator != nil && intent.Action == access.BanPolicyMember && offerBearer != "" {
		capture = func(ctx context.Context, tx *sql.Tx, profiles []string) {
			candidate = relay.operator.captureModerationOffer(ctx, tx, offerBearer, profiles)
		}
	}
	mutate := func(ctx context.Context, tx *sql.Tx) error {
		candidate = relayModerationOffer{}
		_, err := writer.CommitMemberDepartureInTransaction(ctx, tx, stamp, actor, intent, resolve, hasInheritedBan,
			verifyProtectedDepartureIntent, signProtectedServerPolicy, verifyProtectedPolicyDraft, capture)
		return err
	}
	commitCommunity := func() error {
		tx, err := p.store.begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := mutate(ctx, tx); err != nil {
			return err
		}
		return p.store.commit(ctx, tx)
	}

	if gate == nil || gate.authority.db != p.store.db || gate.runtime == nil || gate.runtime.authorityUncertain ||
		intent.Action == access.LiftPolicyMemberBan {
		return "", commitCommunity()
	}

	// Validate the full Community mutation before contacting the Host. If it
	// doesn't touch Relay authority, this same transaction can commit locally.
	tx, err := p.store.begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	head, headErr := gate.authority.current(ctx, tx)
	if err := mutate(ctx, tx); err != nil {
		return "", err
	}
	if headErr != nil {
		// Community must remain operable during a Relay recovery. The gate
		// still compares its authority against the independent Host record.
		return "", p.store.commit(ctx, tx)
	}
	digest, err := gate.authority.authorityDigest(ctx, tx)
	if err == nil && digest == head.Digest {
		return "", p.store.commit(ctx, tx)
	}
	if err := tx.Rollback(); err != nil {
		return "", err
	}
	if err == nil {
		frame, frameErr := signatureFrame("pawtalk-relay-community-departure-v1", p.serverID, p.cutoverDigest,
			gate.authority.scope.RelayID, gate.authority.scope.GenerationID, intent.OperationID)
		if frameErr != nil {
			return "", frameErr
		}
		operation := sha256.Sum256(frame)
		_, observation, observeErr := gate.observeCurrent(ctx)
		if observeErr == nil && observation.head == head {
			held, cancel := context.WithDeadline(ctx, observation.deadline)
			successor, transitionErr := gate.changeObserved(held, observation, hex.EncodeToString(operation[:]), mutate)
			cancel()
			if transitionErr == nil {
				if candidate.profileID != "" {
					return relay.operator.issueModerationOffer(candidate, successor), nil
				}
				return "", nil
			}
		}
	}
	// A pre-commit Host failure must not block Community moderation. If a
	// Host response instead failed after commit, the same signed Community
	// operation resolves to its stored proof, without applying it again.
	return "", commitCommunity()
}
